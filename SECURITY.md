# Reporting a security problem

Found a way for the kit to leak a private detail, touch a file it should not, or be steered by text inside an export? Please tell us privately:

- email **security@treeval.ai**, or
- use **Report a vulnerability** on this repository's Security tab (GitHub private reporting).

**Never send the private value itself**, not even to us. Describe its shape with an invented one, for example: "a name in `customer.alias` stays when it is written `LEVI,Dana`". An invented line of JSON or CSV that shows the problem is the best report.

Please include the version (`python3 anonymize.py --version`) and whether Claude's reads were on.

Fixes go into the next release, and its notes say what was fixed.
