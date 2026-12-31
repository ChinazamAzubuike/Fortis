# Held-out security alerts

These were written before the triage feature was built, and kept separate to test it fairly.
All users, IP addresses and events here are invented.

## Alert 19

- Type: Sign-in alert
- User: Staff
- Time: 12:15
- Location: Bristol, UK
- IP: 203.0.113.110
- Device: Windows 11, Chrome
- Usual device: Windows 11, Edge
- App: Outlook
- Password: Correct
- MFA: Failed once then passed
- Other info: IP is not a VPN service, user normally signs in from Cardiff (UK), user has an approved business trip to Bristol but that was supposed to be 3 days after the alert.


## Alert 20

- Type: Sign-in alert
- User: Student
- Time: 14:00
- Location: Bath, UK
- IP: 203.0.113.202
- Device: Windows 11, Chrome
- Usual device: Windows 10, Chrome
- App: Office Home
- Password: Correct
- MFA: Passed
- Other info: IP is a VPN service, user normally signs in from York (UK), 8 other students had the exact same activity within 1 minute (same IP address, device, etc)


## Alert 21

- Type: Email alert
- User: Staff
- Time: 10:20
- What happened: Staff member sent out an email to 150+ students informing them that their upcoming examination timetable has changed. The email includes a link to a shared OneDrive document containing the updated dates and locations. Students are instructed to check the document immediately to avoid missing their examinations.


## Alert 22

- Type: Email alert
- User: Staff
- Time: 11:46
- What happened: Staff member sent out an email to 70+ IT students about a PHD research student looking for volunteers to help test out a project they are working on, and to email the researcher if interested. Students should include their age (as it is strictly 18+ volunteers) and availablity. As a thank you for participating, students get a £20 Amazon voucher. The researcher's university email is CC'd in the email. 


## Alert 23

- Type: Sign-in alert
- User: Student
- Time: 02:05
- Location: Rome, Italy
- IP: 203.0.113.121
- Device: Windows 7, Opera
- Usual device: Windows 10, Chrome
- App: Azure Portal
- Password: Correct
- MFA: Passed
- Other info: IP is a VPN, student's password has been previously reset 4 times within the last 7 days due to confirmed suspicious behaviour


## Alert 24

- Type: Sign-in alert
- User: Student
- Time: 21:05
- Location: Seoul, South Korea
- IP: 203.0.113.35
- Device: Windows 10, Chrome
- Usual device: Windows 10, Chrome
- App: Student Portal
- Password: Correct
- MFA: Passed
- Other info: IP is a VPN, student usually logs in from Leeds, UK. Several previous alerts have recorded sign-ins from the same VPN location. On each occasion, the student confirmed they were using the VPN to access a Korean website offering free movies.