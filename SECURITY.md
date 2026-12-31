# Security

## Report a problem

Please do not open a public issue for a security problem. On the repository page, choose **Security**, then **Report a vulnerability**. Include the version and the steps to repeat it.

Only the newest version gets fixes.

## How Agent Watch protects you

- Installs for your user only and never asks for admin rights.
- Its page is served on this computer only. Every request needs a key made fresh at each start, so other programs and websites cannot read a watch or start one.
- The page can load and run nothing from elsewhere.
- Reading traffic is off by default, asks first, covers one app, and ends with the watch. The key used for it is made fresh, kept in a private folder and deleted at the end. No certificate is added to the computer.
- Hidden keys and passwords are cut out before a message reaches the page. Contents are not saved.
- The Access page only reads. It never starts an MCP server, opens an address or follows a project folder on a network drive. A key's value never reaches the page.
- A new version is offered, never installed by itself. The download must match its published checksum before it runs.
- The system's own commands are run by their full path.
- Every build runs [an attack test](test/security-test/run_security_test.py) and checks its parts against the public list of known flaws. Each release has checksums.

## What it cannot protect against

- A program with admin rights, or one that already controls your user account, can stop Agent Watch or read what it shows.
- Agent Watch is not signed yet. Download it only from this repository and compare the checksum.
- It is not antivirus, and a quiet report is not proof that an app is safe.
