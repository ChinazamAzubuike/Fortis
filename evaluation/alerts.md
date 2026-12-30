# Security alerts

All users, IP addresses and events here are invented. The IPs come from 203.0.113.0/24, a range reserved for examples.

## Alert 1

- User: Staff
- Time: 02:23
- Location: Nottingham, UK
- IP: 203.0.113.10
- Device: Windows 10, Edge
- Usual device: Windows 10, Edge
- App: Application related to IT
- Password: Correct
- MFA: Passed
- Other info: Not using a VPN, user normally signs in from Nottingham (UK), user is IT staff

## Alert 2

- User: Student
- Time: 10:30
- Location: São Paulo, Brazil
- IP: 203.0.113.89
- Device: Windows 7, Chrome
- Usual device: Windows 10, Edge
- App: Azure Portal
- Password: Correct
- MFA: Passed
- Other info: IP belongs to a VPN service, user normally signs in from Manchester (UK)

## Alert 3

- User: Student
- Time: 11:30
- Location: Paris, France
- IP: 203.0.113.55
- Device: Windows 8, Chrome 90
- Usual device: Windows 11, latest Chrome
- App: Gmail
- Password: Correct
- MFA: Failed
- Other info: IP belongs to a VPN service, user normally signs in from Manchester (UK)

## Alert 4

- User: Student
- Time: 05:00
- Location: Glasgow, UK
- IP: 203.0.113.1
- Device: Windows 11, Edge
- Usual device: Windows 11, Edge
- App: Microsoft Teams
- Password: Correct
- MFA: Failed 20 times
- Other info: IP is not a VPN service, user normally signs in from Glasgow (UK)

## Alert 5

- User: Staff
- Time: 13:46
- Location: Nottingham, UK
- IP: 203.0.113.20
- Device: Windows 11, Chrome
- Usual device: Windows 11, Chrome
- App: Microsoft Teams
- Password: Correct
- MFA: Failed twice, then passed
- Other info: IP is not a VPN service, user normally signs in from Nottingham (UK)

## Alert 6

- User: Staff
- Time: 14:00, then 14:02
- Location: Athens, Greece, then Australia 2 minutes later
- IP: 203.0.113.38, then 203.0.113.39
- Device: Windows 11, Chrome
- Usual device: Windows 11, Chrome
- App: Unfamiliar application
- Password: Failed once, then correct
- MFA: Failed twice, then passed
- Other info: IP is a VPN, user normally signs in from Reading (UK), user has never logged in from Greece before

## Alert 7

- User: Staff
- Time: 09:05
- Location: Edinburgh, UK
- IP: 203.0.113.77
- Device: Windows 11, latest Chrome
- Usual device: Windows 11, latest Chrome
- App: Outlook
- Password: Correct
- MFA: Passed
- Other info: User normally signs in from Edinburgh (UK), an alert about this user clicking a malicious link just came up

## Alert 8

- User: Student
- Time: 17:00
- Device: Windows 11, Chrome
- App: Microsoft Forms
- Other info: User sent a Microsoft Forms survey to 200 users within the university asking about exam stress

## Alert 9

- Type: Email alert
- User: Staff
- Time: 13:23
- What happened: Staff member sent out an email to 80+ students and staff regarding a man named John Doe who is getting rid of unused gadgets such as phones, laptops, televisions, etc. Staff member states that whoever is interested should send John Doe their phone number, be willing to pay the shipping fee, and it is a first come, first served basis. Shortly beforehand, there was a previous alert about this staff member downloading potentially malicious software.

## Alert 10

- Type: Sign-in alert
- User: Staff
- Time: 08:45
- Location: Birmingham, UK
- IP: 203.0.113.101
- Device: Windows 11, Edge
- Usual device: Windows 11, Edge
- App: Microsoft Outlook
- Password: Correct
- MFA: Passed
- Other info: IP is not a VPN service, user normally signs in from Birmingham (UK), user has recently returned from annual leave

## Alert 11

- Type: Sign-in alert
- User: Student
- Time: 03:17
- Location: Moscow, Russia
- IP: 203.0.113.102
- Device: Linux, Firefox
- Usual device: Windows 11, Chrome
- App: Microsoft OneDrive
- Password: Correct
- MFA: Not required
- Other info: IP is not a VPN service, user normally signs in from Leeds (UK), 70 files were downloaded within 5 minutes, user has never signed in from Russia before

## Alert 12

- Type: Sign-in alert
- User: Student
- Time: 22:40
- Location: Manchester, UK
- IP: 203.0.113.104
- Device: Windows 11, Chrome
- Usual device: Windows 11, Chrome
- App: University Student Portal
- Password: Failed 7 times, then correct
- MFA: Passed
- Other info: IP is not a VPN service, user normally signs in from Manchester (UK), 7 failed password attempts occurred within 1 minute, user has not reported any sign-in difficulties, user changed their password shortly after the 7th fail

## Alert 13

- Type: Sign-in alert
- User: Staff
- Time: 16:20
- Location: Dublin, Ireland
- IP: 203.0.113.105
- Device: macOS, Safari
- Usual device: Windows 11, Edge
- App: Microsoft SharePoint
- Password: Correct
- MFA: Passed
- Other info: IP belongs to a hotel Wi-Fi network, user normally signs in from Liverpool (UK), user has an approved business trip to Ireland, this is their first sign-in using a Mac

## Alert 14

- Type: Inbox rule alert
- User: Staff
- Time: 09:32
- Location: Nottingham, UK
- IP: 203.0.113.91
- Device: Windows 11, Chrome
- Usual device: Windows 11, Chrome
- What happened: A new Outlook inbox rule was created that automatically moves emails containing the words "invoice", "payment" or "bank details" into the Deleted Items folder.
- Other info: User works in the university's Finance department, the rule was created shortly after a successful login, password was correct and MFA passed. User normally signs in from Nottingham, no unusual IP addresses were detected, the user has not previously created similar inbox rules.

## Alert 15

- Type: Sign-in alert
- User: Staff
- Time: 10:05
- Location: Cardiff, UK
- IP: 203.0.113.107
- Device: Windows 11, Edge
- Usual device: Windows 11, Edge
- App: Microsoft Outlook
- Password: Correct
- MFA: Passed
- Other info: IP is not a VPN service, user normally signs in from Cardiff (UK), a new inbox rule was created to automatically forward all incoming emails to a colleague while the user in question is on leave, user works in the university finance department

## Alert 16

- Type: Email alert
- User: Staff
- Time: 09:42
- What happened: A staff member in the university finance department sent an email to 45 colleagues stating that the university's payroll provider had changed. The email instructed recipients to update their bank details using an external website before Friday. The email was sent from the staff member's legitimate university email address.
- Other info: The staff member normally sends payroll-related communications. However, the website was registered only 3 days ago, and the university has not announced any changes to its payroll provider.

## Alert 17

- Type: App permission alert
- User: Staff
- Time: 11:32
- Location: London, UK
- IP: 203.0.113.122
- Device: Windows 11, Chrome
- Usual device: Windows 11, Chrome
- App: Microsoft Outlook
- Password: Correct
- MFA: Passed
- Other info: User normally signs in from London (UK), IP is not a VPN service, and there are no unusual sign-in failures. However, 15 minutes after signing in, the user granted an unfamiliar third-party application permission to read their mailbox. The application is called "Calendar Productivity Assistant" and has not been approved by the university.

## Alert 18

- Type: Email security alert
- User: Staff
- Time: 12:07
- What happened: A university staff member received an email from an external supplier requesting payment of an outstanding £8,400 invoice. The email stated that the supplier's bank account details had recently changed.
- Other info: The email appears in an existing conversation with the supplier, references a genuine purchase order and contains the correct invoice number. However, the sender's email address differs from the supplier's usual address by one character. The supplier has not independently confirmed the change. The staff member paid the invoice.
