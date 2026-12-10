# Security Log File Analyzer

A lightweight Python command-line tool that parses server authentication logs, detects repeated failed login attempts (brute-force patterns), flags suspicious IP addresses, and generates a structured JSON security report.

## Features
- **Regex Log Parsing:** Extracts timestamps, login status, targeted usernames, and IPv4 addresses using pre-compiled Regular Expressions.
- **Brute-Force Detection:** Flags IP addresses that exceed a configurable failed-login threshold and assigns `MEDIUM` or `HIGH` severity levels.
- **Memory-Efficient Processing:** Streams log files line-by-line ($O(1)$ space relative to file size) and uses hash-based collections (`defaultdict`, `set`) for $O(N)$ linear-time analysis.
- **Automated JSON Reporting:** Outputs a clean summary to the terminal and exports detailed alert metrics to a `.json` file.

## Tech Stack
- **Language:** Python 3
- **Standard Libraries:** `re`, `collections`, `json`, `argparse`

1. Clone the repository:
   ```bash
   git clone [https://github.com/hajera-rafi/log-file-analyzer.git](https://github.com/hajera-rafi/log-file-analyzer.git)
   cd log-file-analyzer