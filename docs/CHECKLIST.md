# Network Penetration Testing Checklist

## 1. Scope & Rules of Engagement (do this before touching anything)

Never run a single scan command before this section is signed off — unauthorized scanning of IPs outside the agreed range is the single most common way a legitimate pentest turns into a legal problem.

- [ ] Signed authorization letter / Statement of Work (SOW) on file, naming you by name
- [ ] Exact in-scope IP ranges/CIDRs and domains written down (copy verbatim from the SOW, don't retype from memory)
- [ ] Explicit out-of-scope hosts/subnets listed (e.g. third-party SaaS, shared infra, production DBs if excluded)
- [ ] Testing window confirmed (dates + hours; note any blackout periods — payroll runs, month-end, etc.)
- [ ] Rules on exploitation confirmed: scan-only, or exploitation authorized? DoS-risk tests (e.g. aggressive fuzzing) allowed or excluded?
- [ ] Emergency contact + escalation path confirmed (who to call if something breaks or a critical live issue is found)
- [ ] Source IP(s) you'll test from shared with the client's SOC/NOC so your traffic isn't mistaken for a real attack
- [ ] Data handling agreed (what you can extract as evidence, how it's stored/destroyed after the report)

**Tool:** no scanner here — keep scope in a plain tracking file (a `scope.txt` of allowed CIDRs, or a spreadsheet) and diff every target list against it before each phase. This is the same scope-gate principle used in `HoneyBadger` (see your other repo) — refuse to run against anything not on that list.

## 2. Passive Reconnaissance (no packets touch the target yet)

Gathers information from public sources only — nothing here sends traffic to the client's infrastructure, so it's safe to run even before the engagement window formally opens (check your SOW on this).

| Goal | Tool | Example command |
| --- | --- | --- |
| WHOIS / domain registration info | `whois` | `whois company.com` |
| DNS records (A, MX, NS, TXT) | `dig` | `dig company.com ANY +noall +answer` |
| Passive subdomain enumeration | `subfinder` | `subfinder -d company.com -silent -o subs.txt` |
| Passive subdomain enumeration (alt source set) | `amass` | `amass enum -passive -d company.com -o amass_subs.txt` |
| Email / employee / breach OSINT | `theHarvester` | `theHarvester -d company.com -b all -l 200` |
| Internet-exposed device/service search | Shodan / Censys (web or CLI) | `shodan search org:"Company Name"` |
| Historical DNS / infra changes | SecurityTrails, crt.sh (cert transparency) | browse `crt.sh/?q=company.com` |
| Google dorking for exposed docs/portals | manual search operators | `site:company.com filetype:pdf` |

**Checklist**

- [ ] Root domain(s) and all subsidiaries confirmed with the client contact
- [ ] Subdomain list merged from subfinder + amass + crt.sh, deduped
- [ ] Employee names/emails noted (useful for later social-engineering-adjacent findings, if in scope)
- [ ] Any exposed cloud storage (S3 buckets, Azure blobs) or code repos (GitHub) noted for manual review

**Additional OSINT tools**

| Goal | Tool | Example command |
| --- | --- | --- |
| OSINT recon framework (automates many lookups) | `recon-ng` | `recon-ng` → `marketplace install all` → `workspaces create company` → `modules load recon/domains-hosts/*` → `options set SOURCE company.com` → `run` |
| Internet-exposed device/service search (alt to Shodan) | Censys | `censys search "services.service_name: HTTP and dns.names: company.com"` (web UI or CLI) |

## 3. Active Scanning: Host Discovery & Port Scanning

First traffic that actually touches the target network. Only run against hosts confirmed in Section 1's scope list, inside the agreed testing window.

**Host discovery** — find which IPs in the range are alive:

```
nmap -sn 10.0.0.0/24 -oA host_discovery
```

`-sn` = ping scan, no port scan yet. `-oA` saves output in all formats (useful for later tools that parse it).

**Fast initial port sweep** — find open ports quickly across many hosts:

```
masscan -p1-65535 10.0.0.0/24 --rate 1000 -oG masscan_output.txt
```

Keep `--rate` conservative on a production network — a high rate can look like, or cause, a denial of service.

**Full TCP port scan per live host** — thorough, slower:

```
nmap -p- -T4 -oA full_tcp_scan 10.0.0.15
```

`-p-` scans all 65535 TCP ports; `-T4` is an aggressive-but-safe timing template for internal networks (use `-T2` or `-T3` on sensitive/legacy systems).

**Service & version detection + default scripts** — once you know which ports are open:

```
nmap -sV -sC -p 22,80,443,445 -oA service_scan 10.0.0.15
```

`-sV` detects service/version, `-sC` runs nmap's default safe script set (banner grabs, basic checks).

**UDP scan** (often skipped, but DNS/SNMP/NTP issues live here):

```
nmap -sU --top-ports 20 -oA udp_scan 10.0.0.15
```

**Checklist**

- [ ] Live-host list confirmed against scope — anything not on the list gets dropped, not scanned
- [ ] Full TCP scan run on every live in-scope host
- [ ] Service/version detection run on all discovered open ports
- [ ] UDP scan run at least on common services (53, 161, 123)
- [ ] Scan timing throttled down for any host flagged as sensitive/legacy by the client

## 4. Service Enumeration (by protocol)

For each open port found in Section 3, dig into what the service actually exposes — this is where most real findings start.

**SMB (139, 445)**

```
enum4linux -a 10.0.0.15
smbclient -L //10.0.0.15/ -N
crackmapexec smb 10.0.0.15 --shares
```

Look for: null-session access, anonymous share listing, SMBv1 still enabled, weak signing config.

**FTP (21)**

```
nmap --script ftp-anon -p 21 10.0.0.15
```

Look for: anonymous login allowed, writable directories, cleartext credential transmission.

**SSH (22)**

```
nmap --script ssh2-enum-algos,ssh-auth-methods -p 22 10.0.0.15
```

Look for: weak ciphers/MACs, password auth enabled where keys-only was expected, outdated version.

**HTTP/HTTPS (80, 443, and other web ports)**

```
whatweb http://10.0.0.15
nikto -h http://10.0.0.15
gobuster dir -u http://10.0.0.15 -w /usr/share/wordlists/dirb/common.txt -x php,asp,aspx
```

`whatweb` fingerprints the tech stack; `nikto` flags common misconfigs/outdated software; `gobuster` brute-forces directory/file paths. (For deeper web-app testing once a target app is identified, switch to the `HoneyBadger` tool from your other repo — IDOR, CORS, access control, plus nuclei/dalfox/jwt_tool wrappers.)

**DNS (53)**

```
dig axfr @ns1.company.com company.com
dnsrecon -d company.com -t axfr
```

Look for: zone transfer allowed to an unauthorized host (this alone is a reportable finding).

**SNMP (161)**

```
snmpwalk -c public -v1 10.0.0.15
onesixtyone -c community_strings.txt 10.0.0.15
```

Look for: default community strings (`public`/`private`) still active — these often leak full device configs.

**Checklist**

- [ ] Every open port from Section 3 enumerated with the matching tool above
- [ ] Default/weak credentials tested only where explicitly authorized in the SOW
- [ ] Service banners/versions logged for the vulnerability-assessment phase
- [ ] Any anonymous/unauthenticated access noted with exact command + output as evidence

**More HTTP enumeration**

```
dirsearch -u http://10.0.0.15 -e php,asp,aspx,html
curl -I http://10.0.0.15                  # quick header/banner grab
curl -s http://10.0.0.15/robots.txt       # check for disclosed paths
```

`dirsearch` is a faster alternative/companion to `gobuster` for directory brute-forcing with built-in recursive scanning. `curl` is useful for quick manual checks (headers, redirects, raw responses) before reaching for a heavier tool.

**Authenticated service testing — credential checks (only where explicitly authorized)**

```
hydra -L userlist.txt -P passwordlist.txt ssh://10.0.0.15
hydra -l admin -P passwordlist.txt 10.0.0.15 http-post-form "/login:user=^USER^&pass=^PASS^:Invalid"
```

`hydra` tests login forms/services against a credential list. This is one of the more disruptive checks in the toolkit — confirm it's explicitly authorized in the SOW (Section 1), use low thread counts to avoid lockouts/DoS, and coordinate timing with the client if account lockout policies are in place.

**SMB/AD enumeration across many hosts at once**

```
netexec smb 10.0.0.0/24 -u userlist.txt -p passwordlist.txt
netexec smb 10.0.0.15 -u admin -p 'password' --shares
```

`netexec` (the actively maintained successor to `crackmapexec`, same syntax family) sprays or validates credentials across a whole subnet and enumerates shares/sessions — useful once you have a candidate credential pair from Section 7.

## 5. Vulnerability Assessment

Match the service/version data from Section 4 against known vulnerabilities before touching exploitation.

**nmap's vulnerability scripts** — quick first pass:

```
nmap --script vuln -p 22,80,443,445 10.0.0.15
```

**searchsploit** — offline Exploit-DB lookup by service/version (correlation only, doesn't run anything):

```
searchsploit apache 2.4.49
searchsploit -m <exploit-id>   # copies the matching PoC locally to review before deciding whether to use it
```

**nuclei** — template-based scanning across CVEs, misconfigs, exposed panels:

```
nuclei -u http://10.0.0.15 -t cves/ -t misconfiguration/ -severity medium,high,critical
```

**Authenticated vulnerability scanner** (if the engagement includes one — Nessus/OpenVAS), run a full authenticated scan against in-scope hosts and export the findings for cross-reference; don't rely on an unauthenticated scan alone, it misses most patch-level issues.

**Checklist**

- [ ] Every service/version pair checked against at least nmap vuln scripts + searchsploit
- [ ] nuclei run against all in-scope web services
- [ ] Each candidate finding cross-checked against the actual running version (searchsploit/nuclei results list CVEs by version range — confirm the target's exact version falls in that range before flagging)
- [ ] False positives weeded out before moving to exploitation — a banner match isn't confirmation

**OpenVAS (authenticated/unauthenticated vulnerability scanner)**

```
# via GVM web UI: Scans → Tasks → New Task → set target + scan config → Start
# or via CLI (gvm-cli / gvm-tools):
gvm-cli socket --xml "<get_tasks/>"
```

OpenVAS is typically run from its web UI (Greenbone Vulnerability Management). Run a full authenticated scan for the most accurate results — unauthenticated scans miss most patch-level findings. Export the report (PDF/CSV) and cross-reference its findings against the nmap/searchsploit/nuclei results above; OpenVAS tends to over-flag, so verify each high/critical finding manually before including it in the report.

## 6. Exploitation (only if the SOW explicitly authorizes it)

Many engagements are scan-and-report only. Confirm Section 1's checklist before running anything here — exploitation on a scan-only engagement is a contract and potentially legal violation, not just a mistake.

**Metasploit Framework** — the standard tool for verifying a vulnerability is actually exploitable, not just theoretically present:

```
msfconsole
search type:exploit cve:2021-XXXXX
use exploit/<matched module path>
set RHOSTS 10.0.0.15
set payload <appropriate payload for the module>
show options        # review every option before running
run
```

Prefer the least invasive verification that proves the point — e.g. a module's `check` command (confirms vulnerability without exploiting) before `run` (actually exploits), where the module supports it:

```
check
```

**Manual verification** — for findings without a Metasploit module, confirm with the minimum action that proves impact (e.g. reading one non-sensitive file via a path traversal, not dumping the whole filesystem).

**Checklist**

- [ ] Exploitation explicitly authorized in the SOW for this specific host/finding
- [ ] `check` run before `run` wherever the module supports it
- [ ] Every exploitation attempt logged: timestamp, command, target, outcome
- [ ] Stop at proof-of-impact — don't escalate further than needed to confirm the finding, unless post-exploitation is separately authorized (Section 7)
- [ ] Any unstable service or crash reported to the emergency contact immediately, not just noted for the final report

## 7. Post-Exploitation & Lateral Movement (if separately authorized)

This phase demonstrates real business impact — how far an attacker could actually get — and is usually its own authorization line item separate from initial exploitation.

| Goal | Tool | Notes |
| --- | --- | --- |
| Privilege escalation enumeration (Linux) | `linpeas.sh` | Run, review output, don't auto-exploit every finding it lists |
| Privilege escalation enumeration (Windows) | `winpeas.exe` | Same — it's a checklist generator, not an auto-exploit tool |
| Credential harvesting review | `mimikatz` (Windows, authorized engagements only) | Extremely sensitive — confirm explicit authorization and handling rules before use |
| Network pivoting | `proxychains` + Metasploit `autoroute`/`socks_proxy` | Routes further scanning through a compromised host to reach otherwise-unreachable internal segments |
| Active Directory enumeration | `BloodHound` + `SharpHound` collector | Maps attack paths to Domain Admin — very high-value finding for the report |

**Checklist**

- [ ] Post-exploitation explicitly authorized (separate from "exploitation allowed")
- [ ] Any credentials captured handled per the data-handling agreement from Section 1 — never stored in plaintext in your notes
- [ ] Pivoting stays within the originally agreed scope — a reachable host two hops away is still out of scope if it wasn't on the list
- [ ] Stop at proving the attack path (e.g. "this path reaches Domain Admin") rather than actually taking the final action, unless the client wants a full compromise demonstrated

**Offline password hash cracking**

```
john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt
john --show hashes.txt     # view cracked results
```

`john` (John the Ripper) cracks password hashes captured during exploitation (e.g. from a dumped SAM/NTDS, `/etc/shadow`, or a service's credential store). Confirms whether weak/reused passwords are in play — a strong finding for the report. Run against a dictionary first (`rockyou.txt` is the standard starting wordlist), then rules/brute-force only if time and scope allow.

## 8. Reporting & Cleanup

**Evidence to collect throughout** (not just at the end):

- [ ] Screenshot or terminal log for every confirmed finding, with timestamp
- [ ] Exact command used for each finding (so the client can reproduce it)
- [ ] Affected host/IP, port, service version for each finding

**Report structure**

1. Executive summary — plain-language, for non-technical stakeholders: overall risk posture, number of critical/high findings, business impact in one paragraph
2. Scope & methodology — what was tested, dates, tools used, any limitations
3. Findings table — one row per finding: title, CVSS score, affected host(s), evidence, remediation
4. Detailed findings — one section per finding: description, reproduction steps, evidence (screenshot/output), business risk, remediation guidance, references (CVE, CWE)
5. Appendix — raw scan output, full host/port inventory

**Risk rating** — use CVSS v3.1 as the base score, note in the report; the client's risk appetite may reclassify based on business context (e.g. an internal-only finding rated lower than the same issue exposed to the internet).

**Cleanup checklist**

- [ ] Any shells, backdoors, or test accounts created during exploitation removed
- [ ] Any configuration changes made during testing reverted
- [ ] Confirm with the client's technical contact that cleanup is verified on their end too
- [ ] All captured credentials/sensitive data destroyed per the data-handling agreement, confirmed in writing
- [ ] Final report delivered through the agreed secure channel (encrypted email, client portal) — never a plain email attachment for a report containing live vulnerability details

## Tool Index (quick reference — all 18 tools, where each lives in this checklist)

| Tool | Phase | Purpose |
| --- | --- | --- |
| `dig` | 2. Passive Recon | DNS record lookup |
| `theHarvester` | 2. Passive Recon | Email/employee/breach OSINT |
| `shodan` | 2. Passive Recon | Internet-exposed device/service search |
| `recon-ng` | 2. Passive Recon | OSINT automation framework |
| `censys` | 2. Passive Recon | Internet-exposed device/service search (alt to Shodan) |
| `nmap` | 3. Active Scanning | Host discovery, port scan, service/version detection |
| `enum4linux` | 4. Service Enumeration | SMB null-session/share enumeration |
| `curl` | 4. Service Enumeration | Manual HTTP header/banner/path checks |
| `dirsearch` | 4. Service Enumeration | Web directory/file brute-forcing |
| `hydra` | 4. Service Enumeration | Authenticated service/login credential testing |
| `netexec` | 4. Service Enumeration / 7. Post-Exploitation | SMB/AD credential spraying & enumeration across hosts |
| `openvas` | 5. Vulnerability Assessment | Authenticated/unauthenticated vulnerability scanning |
| `searchsploit` | 5. Vulnerability Assessment | Offline Exploit-DB lookup by service/version |
| `nuclei` | 5. Vulnerability Assessment | Template-based CVE/misconfig scanning |
| `metasploit` | 6. Exploitation | Exploit verification framework |
| `linpeas` | 7. Post-Exploitation | Linux privilege-escalation enumeration |
| `winpeas` | 7. Post-Exploitation | Windows privilege-escalation enumeration |
| `bloodhound` | 7. Post-Exploitation | Active Directory attack-path mapping |
| `johntheripper` | 7. Post-Exploitation | Offline password hash cracking |

All 18 tools you listed are now covered above, each in the phase where it's actually used.
