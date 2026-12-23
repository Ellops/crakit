# Security policy

Please report a vulnerability in private, with
[a GitHub security advisory](https://github.com/Ellops/crakit/security/advisories/new).
Do not open a public issue for it.

These would be vulnerabilities in `crakit`, for example:

- `verify` accepts a bundle that was changed or signed with another key
- `check` passes although a given advisory applies
- a bundle makes `verify` read or write outside its folder

Say which version you used, and add the smallest input that shows the problem. Fixes are
made on `main`.
