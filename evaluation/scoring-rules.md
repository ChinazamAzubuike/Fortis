# Scoring rules for security alerts

These rules decide the correct verdict for each alert, so every answer is marked the same way.

## What each verdict means

| Verdict | When |
|---|---|
| 🔴 Compromised | Several strong clues together, like an unusual location, a very old device and a sensitive app, or a strange login soon after a phishing click |
| 🟡 Needs checking | Mixed clues, like an unusual location with MFA passed and a possible VPN, or a clicked link with no strange logins yet |
| 🟢 Fine | A normal explanation fits, like a harmless survey, or leaked old passwords where every login fails |

## Rules

| # | Verdict | When | Explanation |
|---|---|---|---|
| 1 | Compromised | User constantly getting compromised even after password was changed | Could indicate that the user has malware on their device, or keeps changing their password to their previous one |
| 2 | Needs checking | Very old device being used (e.g. Windows 7) | If a user usually logs in with Windows 10/11, it's usually suspicious if they log in with Windows 7/8. However, the user could be borrowing an older device temporarily |
| 3 | Compromised | Old device and sensitive app/software (e.g. Office Home, Azure Portal) | Older devices are usually unpatched and lack modern defences |
| 4 | Needs checking | Downgraded Chrome version from what the user usually used | Sometimes when a user logs in to a specific Microsoft service, the Chrome version comes up as downgraded |
| 5 | Needs checking | Downgraded Edge version from what the user usually used | Sometimes when a user logs in to a specific Microsoft service, the Edge version comes up as downgraded |
| 6 | Needs checking | User uses a different OS than usual (usually Linux) | If a user always uses Windows then suddenly they're logging in using Linux. Keep in mind the user might be an IT student/staff |
| 7 | Compromised | Unusual login right after a malicious URL click | We view the URL in a sandbox and it's usually directing the user to a fake Microsoft login page |
| 8 | Needs checking | No unusual login right after a malicious URL click | Hacker may try to log in later |
| 9 | Needs checking | Login from an unusual location with MFA passed and a possible VPN | Could be an attacker logging in (attackers like to use VPNs to hide their tracks), or the authorised user may be using a VPN |
| 10 | Needs checking | Impossible login (e.g. a user logs in from the UK, then 2 minutes later has a login from France) | User could be using a VPN, or there could be issues with geolocation |
| 11 | Fine | Microsoft Forms survey sent to multiple users | Students usually send MS Forms surveys as part of an assignment |
| 12 | Fine | Multiple failed logins (wrong password), and none of them worked | User's old password was leaked and attackers are trying to log in with the old one |
| 13 | Needs checking | Password was correct, but MFA failed many times | Could be the authorised user struggling to log in, or possibly MFA fatigue |
| 14 | Compromised | Scam or phishing email sent from a real university account | It's unusual for the user, and an attacker may be using their account to trick other people |
| 15 | Compromised | New inbox rule that hides emails about money | It may be trying to conceal fraudulent transactions |
| 16 | Fine | New inbox rule with a normal explanation (e.g. forwarding to a colleague during leave) | Staff often need someone to cover their emails while they are away |
| 17 | Needs checking | User gave an unapproved app access to their mailbox | The app can read their emails, but the user may have a genuine reason |
| 18 | Needs checking | Account looks safe, but the user may have been tricked or done something risky | A legitimate account can still be used for suspicious activity, so the user's actions need investigating |
