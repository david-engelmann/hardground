# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `hardground` (for example, signature verification bypass, leakage check evasion, or grader sandbox escape), please report it privately to the maintainer (`david.engelmann44@gmail.com`) or via GitHub Private Vulnerability Reporting instead of opening a public issue.

## Grader Fuzzing Safety Boundaries

- `hardground audit-grader` runs candidate exploit probes in isolated temporary working directories with cleared environment variables (`env_clear()`) and wall-clock kill deadlines.
- Resource-exhaustion patterns such as shell fork bombs (`:(){ :|:& };:`) are checked via static source screening (`execute_in_subprocess = false`) and are never executed on the host.
- When auditing untrusted grading harnesses on shared infrastructure, run `hardground audit-grader` inside an OS container or VM with strict `RLIMIT_NPROC` / memory limits.
