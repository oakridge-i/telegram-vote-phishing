# MITRE ATT&CK mapping

Enterprise ATT&CK, best-fit mapping. Some behaviours (for example abuse of Telegram mini-app login links) have no exact technique, so the closest one is listed with a note.

| Tactic | Technique | How it shows up in this campaign |
|---|---|---|
| Resource Development | [T1583.001](https://attack.mitre.org/techniques/T1583/001/) Acquire Infrastructure: Domains | 12 cheap domains (`vote-*.click`, others) registered in one week |
| Resource Development | [T1583.003](https://attack.mitre.org/techniques/T1583/003/) Acquire Infrastructure: Virtual Private Server | Front at Neterra, backend at Calibour |
| Resource Development | [T1588.004](https://attack.mitre.org/techniques/T1588/004/) Obtain Capabilities: Digital Certificates | Let's Encrypt wildcard for each domain |
| Resource Development | [T1586.001](https://attack.mitre.org/techniques/T1586/001/) Compromise Accounts: Social Media Accounts | Stolen Telegram accounts are used to send the lure |
| Resource Development | [T1608.005](https://attack.mitre.org/techniques/T1608/005/) Stage Capabilities: Link Target | Per-audience slugs (`/pedagogsaratov`, `/labdiagnost`, …) |
| Initial Access | [T1566.003](https://attack.mitre.org/techniques/T1566/003/) Phishing: Spearphishing via Service | Lure delivered as a Telegram private message |
| Lateral Movement | [T1534](https://attack.mitre.org/techniques/T1534/) Internal Spearphishing | Each victim's account messages all of its contacts |
| Execution | [T1204.001](https://attack.mitre.org/techniques/T1204/001/) User Execution: Malicious Link | Victim opens the link and presses "Log in via Telegram" |
| Defense Evasion | [T1656](https://attack.mitre.org/techniques/T1656/) Impersonation | Fake contest page and a cloned Telegram Web client |
| Defense Evasion | [T1480](https://attack.mitre.org/techniques/T1480/) Execution Guardrails | Client served only with landing `Referer` + cookie; everything else → Google |
| Defense Evasion | [T1027](https://attack.mitre.org/techniques/T1027/) Obfuscated Files or Information | String-array obfuscation of the worker chunk |
| Defense Evasion | [T1070](https://attack.mitre.org/techniques/T1070/) Indicator Removal | Blocks the Wallet bot and clears "recent apps" in the victim's account |
| Credential Access | [T1056.003](https://attack.mitre.org/techniques/T1056/003/) Input Capture: Web Portal Capture | Phone number and 2FA password entered into the fake client |
| Credential Access | [T1111](https://attack.mitre.org/techniques/T1111/) Multi-Factor Authentication Interception | Login code relayed in real time; victim told to approve the "New login" prompt |
| Credential Access | [T1539](https://attack.mitre.org/techniques/T1539/) Steal Web Session Cookie | Whole browser storage with MTProto auth keys is exfiltrated (closest fit) |
| Credential Access | [T1528](https://attack.mitre.org/techniques/T1528/) Steal Application Access Token | Signed login links for Wallet / CryptoBot / Notcoin mini-apps (closest fit) |
| Command and Control | [T1090.002](https://attack.mitre.org/techniques/T1090/002/) Proxy: External Proxy | WebSocket relays `pluto` … `kws5` `/apiws` |
| Command and Control | [T1001](https://attack.mitre.org/techniques/T1001/) Data Obfuscation | Upload body disguised as an image, XOR-encoded |
| Exfiltration | [T1041](https://attack.mitre.org/techniques/T1041/) Exfiltration Over C2 Channel | POST to `/<5>/settings/<6>` on the campaign domain |
| Impact | [T1657](https://attack.mitre.org/techniques/T1657/) Financial Theft | Telegram Stars, gifts and crypto wallets |
| Defense Evasion | [T1550.004](https://attack.mitre.org/techniques/T1550/004/) Use Alternate Authentication Material: Web Session Cookie | Stolen session kept alive; looks like Telegram Desktop (`api_id 2040`) |
