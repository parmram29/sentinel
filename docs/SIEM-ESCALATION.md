# Sentinel -> Enterprise SIEM/SOC: Gap Analysis and Escalation Report

> External advisory review of Sentinel at commit 63dc02e (6 Sep 2026),
> saved here so it survives and is version-controlled. Reproduced as
> received, with box-drawing characters, typographic dashes and section
> signs normalised to plain ASCII to match this repository's house style.
> The assessment and roadmap are the reviewer's; where the project acts on
> them, the work is tracked in docs/RESUME.md and the commit history.

---

```
SENTINEL -> ENTERPRISE SIEM/SOC
GAP ANALYSIS & ESCALATION REPORT
===================================

Prepared by: Cybersecurity Expert Assessment
Subject: Sentinel capstone (commit 63dc02e, 6 Sep 2026)
Classification: Advisory - for project owner and senior reviewer

-------------------------------------------------------------------
PART 1: WHAT SENTINEL IS TODAY (HONEST ASSESSMENT)
-------------------------------------------------------------------

Sentinel is a vulnerability scanner - specifically, a SAST tool
with dependency checking and limited network scanning. It performs
point-in-time analysis: you give it code or a URL, it returns findings.

A SIEM is a continuous monitoring platform. It ingests log streams
from hundreds of sources in real-time, correlates events across
time and sources, detects ongoing threats, manages incidents, and
orchestrates automated responses.

These are different product categories. The escalation path is not
"add more detectors to Sentinel." It is build a SIEM layer that
uses Sentinel as one of its detection inputs, alongside dozens
of others.

---------------------------------------------------------------
WHAT WORKS WELL (reference by report section)
---------------------------------------------------------------

1. FOUR-DETECTOR ARCHITECTURE (section 07)
   Clean separation of deterministic detectors (secret scanner,
   dependency checker, host checks) from probabilistic (language
   model). Architecturally sound. The modular design is a natural
   foundation for a plugin system.

2. STATISTICAL HONESTY (section 10-11)
   Wilson score intervals instead of normal approximation.
   Ranking on lower bound, not raw proportion. Better than most
   commercial tools. The section 11 trap analysis (normal approximation
   breaking at p=1) is genuinely valuable.

3. EXPECTED-LOSS RANKING (section 12)
   risk(f) = P(real|detector) x impact(severity) x exposure
   Each term separately checkable. Quadrupling severity weights
   is defensible. This model can be EXTENDED to rank correlated
   event sequences, not just individual findings.

4. CVSS FROM-SPEC COMPUTATION (section 13)
   Computed from vector string, not approximated from the word
   "High." Handles the two-weight-table trap and the Roundup trap.
   Checked against 8 published scores.

5. CISA KEV INTEGRATION (section 14)
   1,694 entries, committed offline, exposure multiplier capped
   at 2x. Deliberately reproducible.

6. RACE CONDITION FIX (section 09)
   Three-step check-spend -> single atomic
   UPDATE ... WHERE ... RETURNING. Proved against real PostgreSQL
   under concurrency. Production-grade thinking.

7. DEFENCE IN DEPTH ON SCAN ENDPOINT (section 20)
   Six independent locks, written per-route not shared, logged
   before execution.

8. PASSWORD HASHING (section 19)
   argon2id for passwords (memory-hard, slow).
   SHA-256 for session tokens (fast, appropriate).
   User-enumeration prevention via dummy hash.

9. DATABASE DESIGN (section 08)
   CASCADE/SET NULL/RESTRICT chosen per relationship.
   The weakness_digest view as a structural security boundary
   (the column literally isn't there) is excellent.

10. COST ECONOMICS (section 23)
    Token-output cap as primary cost lever (84% reduction).
    Break-even at $0.31/user/month. Model ladder. Run budget.
    Monthly governor (the atomic ledger from section 09).

11. TESTING PHILOSOPHY (section 22)
    566 tests in four kinds.
    "A test must state its own premise."
    Real HTTP servers, not stubs.
    RESUME marker index with a test asserting it matches.

12. HOST SELF-AUDIT (section 25)
    No input at all (strongest injection prevention).
    Severity drops when a service isn't listening.
    "Unknown is a result, not a pass."
    Audits its own .env permissions.

-------------------------------------------------------------------
PART 2: THE FULL GAP BREAKDOWN
-------------------------------------------------------------------

---------------------------------------------------------------
DOMAIN 1: DATA INGESTION - THE CRITICAL GAP
---------------------------------------------------------------

Sentinel has: Code arrives via paste or URL. Four detectors
examine it. One audit = one analysis.

SIEM requires: Continuous, high-volume, multi-source log
ingestion with parsing, normalization, and enrichment.

MISSING CAPABILITIES:
  [ ] Syslog receiver (RFC 3164/5424) - accept logs from any
      network device, server, or application via UDP/TCP/TLS
  [ ] Windows Event Log collection - Security, System, App,
      Sysmon, PowerShell via WEF or agent
  [ ] Linux log collection - journald, rsyslog, auditd, auth.log
  [ ] Cloud audit logs - AWS CloudTrail, Azure Activity Log,
      GCP Audit Logs (API-based pull)
  [ ] Application log ingestion - JSON, CEF, LEEF, key-value
  [ ] Log parsing & normalization - convert vendor-specific
      formats to a canonical event schema (OCSF recommended)
  [ ] Message bus / event streaming - Kafka/Redpanda for
      buffering, reliable delivery, replay
  [ ] Agent-based collection - lightweight shipper installed
      on endpoints (Filebeat/Winlogbeat equivalent)
  [ ] Ingestion rate target: millions of events per second
      (currently: 1 audit per user action)

WHY IT MATTERS:
Your entire ranking system (section 12) operates on findings from a
single scan. A SIEM's ranking operates on a continuous stream
where the same IP appearing in 10,000 failed logins over 5
minutes is itself the finding. Your expected-loss model would
need to extend from "how likely is this finding real" to "how
likely is this event sequence a threat."

---------------------------------------------------------------
DOMAIN 2: EVENT CORRELATION & REAL-TIME DETECTION
---------------------------------------------------------------

Sentinel has: Four independent detectors, each examining
code/URLs in isolation. No detector's output influences another's.

SIEM requires: A correlation engine connecting events across
time, sources, and entities.

MISSING CAPABILITIES:
  [ ] Cross-source correlation - "Failed login from IP X"
      (firewall) + "new admin account created" (Windows) +
      "outbound connection to known-bad IP" (proxy) within
      10 minutes = one alert
  [ ] Sigma rules - import and execute the open standard for
      detection rules (hundreds of community-authored rules
      available immediately)
  [ ] Temporal correlation - Event A followed by Event B
      within time window T triggers detection
  [ ] Behavioral baselining / UEBA - establish normal behavior
      per user/entity, flag deviations (impossible travel,
      anomalous file access, privilege escalation pattern)
  [ ] Statistical anomaly detection on event streams -
      baselines event rates, port-access patterns, login
      frequencies, flags deviations
      (Note: section 11 Wilson intervals are on detector accuracy,
       not on event streams. This is a different application
       of the same statistical thinking.)
  [ ] Rule DSL - a query/rule language analysts use to write
      custom detections
  [ ] False positive tuning - feedback loop where analysts
      mark findings as FP and the system learns

EXTENSION OPPORTUNITY:
Your section 12 ranking model is the closest thing to correlation
logic, but it ranks individual findings, not event sequences.
Extend it:
  Current:  risk = P(real|detector) x impact x exposure
  Extended: risk = P(threat|event chain) x impact x exposure
  where probability comes from detection-rule accuracy
  (measured the same way you measured detector accuracy in section 11)

---------------------------------------------------------------
DOMAIN 3: SEARCH & INVESTIGATION
---------------------------------------------------------------

Sentinel has: Findings in PostgreSQL (section 08) with weakness_digest
view. Reports generated per audit.

SIEM requires: Interactive search and investigation environment.

MISSING CAPABILITIES:
  [ ] Query language - KQL/SPL/Lucene-equivalent for analysts
      to search across all ingested events
  [ ] Entity pivoting - from an IP -> all hosts it contacted ->
      all users on those hosts -> their auth events
  [ ] Timeline reconstruction - chronological view of all
      events for an entity across all sources
  [ ] Threat hunting workbench - interactive, notebook-style
      environment for hypothesis-driven hunting
  [ ] Saved searches / alerts - analyst saves a search, it
      runs continuously, alerts when new results match
  [ ] Investigation case management - create a case, attach
      evidence, assign ownership, track to resolution

---------------------------------------------------------------
DOMAIN 4: INCIDENT RESPONSE & SOAR
---------------------------------------------------------------

Sentinel has: Defence-in-depth on scan endpoint (section 20).
Security events logged (SET NULL preserves them - section 08).
Fail-closed design (section 18).

SIEM requires: Orchestrated response capability.

MISSING CAPABILITIES:
  [ ] Playbook engine - "If phishing alert -> extract URL ->
      submit to sandbox -> if malicious -> block sender ->
      disable user -> notify manager"
  [ ] Automated containment - isolate host via EDR API,
      block IP on firewall, disable AD account, quarantine email
  [ ] Case/ticket management - incidents with ownership,
      status, evidence, collaboration, SLA tracking
  [ ] Evidence chain of custody - cryptographic integrity for
      evidence collected during investigation
  [ ] MTTD/MTTR tracking - Mean Time To Detect / Mean Time
      To Respond measurement and reporting
  [ ] Action library - API integrations to execute response
      actions on external systems

---------------------------------------------------------------
DOMAIN 5: RED TEAM / OFFENSIVE TOOLKIT
---------------------------------------------------------------

Sentinel has: nmap and nikto with fixed argument lists (section 17).
The caller cannot express flags. This is excellent for a
defensive scanner but means no interactive offensive capability.

RED TEAM REQUIRES A SEPARATE AUTHORIZATION LAYER.
Do NOT relax section 17's security model. Build a separately
authenticated, separately authorized interface for offensive
operations.

MISSING CAPABILITIES:
  [ ] Interactive network discovery - host discovery, port
      scanning, service enumeration, OS fingerprinting with
      operator-controlled parameters
  [ ] Vulnerability scanning - authenticated/unauthenticated
      scanning with CVE matching and CVSS scoring
      (Nessus/OpenVAS equivalent)
  [ ] Web application testing - crawling, active/passive
      scanning, SQLi/XSS/SSRF detection, authenticated testing
      (OWASP ZAP/Burp equivalent)
  [ ] Exploitation framework - Metasploit-equivalent: payload
      generation, exploit execution, post-exploitation
  [ ] Password auditing - hashcat/john-equivalent: hash
      cracking, password policy auditing
  [ ] C2 framework - for authorized engagements: beaconing,
      command execution, lateral movement simulation
  [ ] Phishing simulation - campaign creation, landing pages,
      click/open tracking
  [ ] Wireless testing - 802.11 scanning, WPA/WPA2 assessment
  [ ] Rules of engagement management - written authorization
      scope, target whitelists, time windows, kill switches
  [ ] Red team reporting - engagement scope, findings,
      remediation, risk ratings, executive summary

DESIGN PRINCIPLE:
The section 17 design (caller cannot express flags) is CORRECT for a
defensive scanner. It is WRONG for a red team tool. Red teaming
REQUIRES the operator to control scan parameters, choose
exploitation modules, and adapt in real-time. You need a
separate interface with a separate authorization model - not a
relaxation of the existing scan endpoint.

---------------------------------------------------------------
DOMAIN 6: BLUE TEAM / DEFENSIVE OPERATIONS
---------------------------------------------------------------

Sentinel has: Defence-in-depth (section 20), host self-audit (section 25),
fail-closed design (section 18), security event logging.

MISSING CAPABILITIES:
  [ ] EDR/XDR integration - connect to endpoint agents, pull
      telemetry, trigger response actions
  [ ] NDR (Network Detection & Response) - full packet capture,
      Suricata/Snort/Zeek integration, NetFlow/IPFIX analysis
  [ ] File Integrity Monitoring (FIM) - hash-based monitoring
      of critical files for unauthorized changes
  [ ] Deception technology - honeypots, honeytokens (fake
      credentials, canary files) that alert when accessed
  [ ] Digital forensics - disk imaging, memory acquisition/
      analysis (Volatility equivalent), browser artifact analysis
  [ ] Detection engineering workbench - rule authoring, testing
      against historical data, ATT&CK coverage gap mapping
  [ ] Threat hunting - guided hunt workflows, IOC sweep tools,
      hypothesis templates
  [ ] Purple team exercise management - coordinate red attack
      simulation with blue detection validation

---------------------------------------------------------------
DOMAIN 7: EXTENSIBILITY ARCHITECTURE
---------------------------------------------------------------

Sentinel has: Internally modular detectors (section 06). Well-designed
database (section 08). No external extensibility mechanism.

MISSING CAPABILITIES:
  [ ] Plugin/extension SDK - formal framework where third
      parties add data sources, parsers, detectors, responders,
      dashboards
  [ ] REST API (full CRUD) - every resource queryable and
      manageable via API
  [ ] Webhook system - push notifications to external systems
      when alerts fire, cases update
  [ ] Custom connector framework - connector SDK with templates
      for syslog, REST, database, cloud SDK connectors
  [ ] Custom parser development - Grok/regex/JSON parser
      builder with test-driven development
  [ ] Custom detection rules - Sigma support (industry standard)
  [ ] Custom dashboard widgets - analyst-buildable visualizations
  [ ] Custom report templates - templating engine for compliance
  [ ] API key management - scoped, rate-limited, rotatable keys
      with audit logging
  [ ] Multi-tenancy - DESIGNED but NOT BUILT (section 28). The
      isolation column exists in the database. Finish it.
  [ ] RBAC - extend operator/anonymous distinction (section 20) to
      granular roles: analyst, senior analyst, admin, red teamer,
      blue teamer, auditor, executive viewer

OPPORTUNITY:
Your section 06 architecture (independent detectors merging into a
ranked report) is a good foundation for an extension system.
Each detector is already an independent module with a defined
input (code/URL) and output (findings with confidence).
Extending this to "each detector is a plugin implementing a
defined interface" would be a natural evolution.

---------------------------------------------------------------
DOMAIN 8: THREAT INTELLIGENCE PLATFORM
---------------------------------------------------------------

Sentinel has: CISA KEV catalogue (section 14, 1,694 entries offline).
Advisory database for dependency checking (section 07.2, off by
default for privacy reasons).

MISSING CAPABILITIES:
  [ ] Feed aggregation - multiple TI sources normalized and
      deduplicated
  [ ] IOC lifecycle management - ingest -> enrich -> score ->
      deploy -> expire
  [ ] STIX/TAXII support - industry-standard format for
      receiving and sharing threat intel
  [ ] MISP integration - sync IOCs with MISP instances
  [ ] Threat actor profiling - track TTPs, infrastructure,
      targets of known threat groups
  [ ] Confidence scoring per IOC - weight by source reliability
      and recency

---------------------------------------------------------------
DOMAIN 9: VISUALIZATION & DASHBOARDS
---------------------------------------------------------------

Sentinel has: Reports generated per audit. Text-based. No
real-time dashboards or interactive visualizations.

MISSING CAPABILITIES:
  [ ] Real-time operational dashboards - live event rate,
      alert queue, top sources, geo-IP threat map
  [ ] Custom dashboard builder - drag-and-drop widgets, saved
      searches, shared dashboards
  [ ] MITRE ATT&CK heatmap - detection coverage by technique,
      gaps highlighted
  [ ] Kill chain visualization - map incidents across
      Recon -> Initial Access -> Execution -> Persistence ->
      PrivEsc -> Defense Evasion -> Lateral Movement ->
      Collection -> Exfiltration -> Impact
  [ ] Network topology graph - interactive asset relationship
  [ ] Trend analysis - time-series charts for event volume,
      alert volume, MTTD/MTTR over time
  [ ] Executive scorecard - risk posture, compliance status,
      incident summary, top threats
  [ ] Compliance reporting - pre-built packs for PCI-DSS, HIPAA,
      GDPR, SOC 2, ISO 27001, NIST CSF, CIS Controls

---------------------------------------------------------------
DOMAIN 10: CLOUD & CONTAINER SECURITY
---------------------------------------------------------------

Sentinel has: Nothing. Not mentioned in the report.

MISSING CAPABILITIES:
  [ ] CSPM (Cloud Security Posture Management) - audit cloud
      configurations against CIS benchmarks
  [ ] CWPP (Cloud Workload Protection) - runtime protection
      for VMs and containers
  [ ] Container image scanning - vulnerability scanning of
      Docker images
  [ ] Kubernetes security - RBAC auditing, network policy,
      admission control
  [ ] IaC scanning - Terraform/CloudFormation/Ansible security
      review

---------------------------------------------------------------
DOMAIN 11: ARCHITECTURE & INFRASTRUCTURE
---------------------------------------------------------------

Sentinel has: TypeScript, React 19, Express, PostgreSQL 16.
Single-host deployment. CI on every push. 566 tests.
The section 26 analysis rejecting local LLM on 4GB RAM shows
excellent engineering judgment.

MISSING FOR PRODUCTION SIEM:
  [ ] Distributed, horizontally-scalable architecture - multiple
      ingest nodes, processing nodes, shared storage
  [ ] High availability - no single point of failure, automatic
      failover
  [ ] Message bus - Kafka/Redpanda for event streaming between
      components
  [ ] Container orchestration - Docker + Kubernetes
  [ ] API gateway - rate limiting, authentication, routing
  [ ] Secrets management - Vault equivalent for API keys,
      credentials, certificates
  [ ] Self-monitoring - the SIEM must monitor its own health,
      throughput, latency, error rates
  [ ] Infrastructure as Code - Terraform/Ansible for reproducible
      deployments

NOTE: Your single-host PostgreSQL design is appropriate for the
current tool. It will not scale to SIEM ingestion rates without
fundamental changes. PostgreSQL is excellent for your current
schema (section 08) but a SIEM's hot data typically lives in a search
engine (OpenSearch/Elasticsearch) or column store (ClickHouse)
for query performance at scale.

-------------------------------------------------------------------
PART 3: WHAT THE REPORT DOCUMENT IS MISSING
-------------------------------------------------------------------

As a "Complete Record" for a project aspiring to become a SIEM,
the report is missing these sections:

  [ ] Architecture diagram - system-level diagram showing data
      flow, network boundaries, component relationships, failure
      domains (there is a text flow in section 06 but no architecture
      diagram)
  [ ] API specification - OpenAPI/Swagger documentation
  [ ] Data source inventory - table of every log source supported
      with parser status, field mapping, test coverage
  [ ] MITRE ATT&CK coverage matrix - which techniques your
      detectors cover and which they don't
  [ ] Threat model of Sentinel itself - what if the DB is
      compromised? what if the model provider is malicious?
      what if an operator goes rogue?
  [ ] Performance benchmarks - events/sec ingest rate, search
      latency, alert generation latency, storage efficiency
  [ ] Deployment guide - TLS, network segmentation, secrets
      management, backup/restore, disaster recovery
  [ ] Extension developer guide - plugin interface, connector
      SDK, rule authoring format
  [ ] Operational runbooks - "what to do when X fires," "how
      to onboard a new log source," "how to tune a noisy rule"
  [ ] Compliance mapping - which controls map to NIST 800-53,
      ISO 27001, PCI-DSS, SOC 2

-------------------------------------------------------------------
PART 4: PRIORITIZED ESCALATION ROADMAP
-------------------------------------------------------------------

PHASE 1: LOG INGESTION FOUNDATION (8-12 weeks)
-------------------------------------------------------------
The single most important step. Without data flowing in
continuously, nothing else in a SIEM is possible.

  1. Build a log ingestion API - REST endpoint accepting JSON
     events, validating against schema, storing them
  2. Define a canonical event schema - extend section 08 database design
     with an event table. Use OCSF (Open Cybersecurity Schema
     Framework) as basis, not your own format
  3. Add a syslog receiver - RFC 3164/5424 via UDP/TCP/TLS
  4. Add 3-4 log parsers:
     - Windows Security Event Log
     - Linux auth.log
     - Apache/Nginx access logs
     - Sysmon
  5. Add a search index - PostgreSQL tsvector or external OpenSearch
     for event querying

PHASE 2: DETECTION & CORRELATION ENGINE (8-12 weeks)
-------------------------------------------------------------
The brain. Your section 12 ranking model evolves from ranking individual
findings to ranking correlated event sequences.

  1. Implement Sigma rule support - import and execute the open
     standard for detection rules
  2. Build a correlation engine - "Event A from Source X AND
     Event B from Source Y within T minutes -> Alert C"
     Start with 10-15 baseline correlation rules
  3. Extend your expected-loss model:
     risk = P(threat | event chain) x impact x exposure
  4. Integrate threat intel feeds - start with MISP (free,
     self-hosted) and AlienVault OTX
     Match IOCs (IPs, domains, hashes) against events in real-time
  5. Build an alerting pipeline - detections fire alerts,
     alerts enter a queue, alerts are triaged

PHASE 3: INVESTIGATION & SEARCH (6-10 weeks)
-------------------------------------------------------------
  1. Build a query language - even simple field:value AND
     field:value over time range
  2. Build entity pivoting - from an IP, see all events
     involving it across all sources
  3. Build timeline reconstruction - chronological view of all
     events for a given entity
  4. Build case management - extend section 08 database design with
     an incident table (ownership, status, evidence links)
  5. Map detections to MITRE ATT&CK - every detection carries
     a technique ID; build a coverage heatmap showing gaps

PHASE 4: RESPONSE & SOAR (8-12 weeks)
-------------------------------------------------------------
  1. Build a playbook engine - declarative workflows
  2. Build an action library - API integrations to block IPs,
     isolate hosts, disable accounts, quarantine emails
  3. Add SLA tracking - MTTD and MTTR measurement
  4. Add evidence chain of custody - hash + timestamp for
     evidence collected during investigation

PHASE 5: EXTENSIBILITY PLATFORM (8-12 weeks)
-------------------------------------------------------------
  1. Define the plugin interface - formalize section 06 detector
     architecture: each detector is a plugin implementing
     detect(input) -> Finding[]
  2. Build the REST API - full CRUD on every resource, with
     API key management
  3. Build the connector SDK - templates for syslog, REST,
     database, cloud SDK connectors
  4. Build the rule authoring format - Sigma support
  5. Implement RBAC - extend operator/anonymous distinction (section 20)
     to granular roles
  6. Build multi-tenancy - section 28 says designed but not built.
     The isolation column exists. Finish it.

PHASE 6: RED TEAM TOOLKIT (10-16 weeks)
-------------------------------------------------------------
SEPARATELY AUTHENTICATED. SEPARATELY AUTHORIZED.
Do NOT relax section 17's security model.

  1. Interactive scanner - operator-controlled nmap interface
     with separate authorization layer and rules of engagement
  2. Vulnerability scanner - OpenVAS integration or build own
  3. Web application scanner - OWASP ZAP headless integration
  4. Exploitation framework - Metasploit integration
     (authorized engagements only)
  5. Password auditing - hashcat/john integration
  6. Reporting - engagement scope, findings, remediation

PHASE 7: ADVANCED ANALYTICS (ongoing)
-------------------------------------------------------------
  1. UEBA - behavioral baselining per user/entity
  2. ML-based detection - anomaly detection on event streams
  3. Cloud security - CSPM, CWPP, container scanning
  4. Deception - honeypots and honeytokens

-------------------------------------------------------------------
PART 5: OPEN-STANDARDS ADOPTION CHECKLIST
-------------------------------------------------------------------

Adopt these standards instead of inventing your own:

  [x] CVE/CVSS - already done correctly (section 13)
  [x] CISA KEV - already done correctly (section 14)
  [ ] OCSF (Open Cybersecurity Schema Framework) - for event schema
  [ ] Sigma - for detection rules
  [ ] STIX/TAXII - for threat intel sharing
  [ ] MITRE ATT&CK - for detection coverage mapping
  [ ] MITRE D3FEND - for defensive technique mapping
  [ ] MITRE CAPEC - for attack pattern enumeration
  [ ] CWE - already used for findings (section 02)
  [ ] OpenC2 - for security orchestration commands
  [ ] Veris - for incident description taxonomy

-------------------------------------------------------------------
PART 6: OPEN-SOURCE COMPONENTS TO LEVERAGE
-------------------------------------------------------------------

Don't build everything from scratch. Use these:

EVENT STREAMING:
  - Kafka / Redpanda - message bus between components

SEARCH & STORAGE:
  - OpenSearch - search engine for full-text event queries
  - ClickHouse - column store for high-speed analytics
  - MinIO - S3-compatible object storage for cold/archive

LOG COLLECTION:
  - Filebeat / Winlogbeat - lightweight log shippers
  - Fluent Bit - multi-platform log processor
  - Vector - high-performance log pipeline

NETWORK IDS:
  - Suricata - IDS/IPS with signature and protocol analysis
  - Zeek (formerly Bro) - network security monitoring
  - nmap - already integrated (section 07.4)

VULNERABILITY SCANNING:
  - OpenVAS (Greenbone) - vulnerability scanner
  - OWASP ZAP - web application scanner (headless mode)
  - Trivy - container image scanning

THREAT INTELLIGENCE:
  - MISP - threat intelligence platform
  - OpenCTI - threat intelligence management
  - abuse.ch - feed APIs (URLhaus, ThreatFox, MalwareBazaar)

INCIDENT RESPONSE:
  - TheHive - incident response platform
  - Cortex - automated analysis engine (companion to TheHive)

DETECTION RULES:
  - Sigma - generic signature format
  - YARA - file/memory pattern matching

ENDPOINT MONITORING:
  - Wazuh - open source EDR/XDR/SIEM
  - osquery - endpoint query framework

HONEYTOKENS/DECEPTION:
  - Canarytokens (Thinkst) - honeytoken generation
  - T-Pot - honeypot platform

-------------------------------------------------------------------
PART 7: EVALUATING EXTERNAL OPEN-SOURCE PROJECTS
-------------------------------------------------------------------

When evaluating ANY open-source SOC/SIEM/AI-SOC project
(including github.com/beenuar/AiSOC), score it against this
checklist. Clone the repo and answer these questions:

A. ARCHITECTURE ASSESSMENT
   [ ] Is it monolithic or distributed?
   [ ] What language(s)? Do they match Sentinel's TypeScript/
       React/Express/PostgreSQL stack?
   [ ] Does it use a message bus (Kafka/Redis/RabbitMQ)?
   [ ] Can components be extracted independently, or is it
       tightly coupled?

B. DATA INGESTION
   [ ] What log sources does it support?
   [ ] Does it have a syslog receiver?
   [ ] Does it have a REST ingestion API you can call?
   [ ] What parsing/normalization does it do?
   [ ] Does it use OCSF or its own schema?

C. DETECTION ENGINE
   [ ] Does it support Sigma rules?
   [ ] Does it have a correlation engine?
   [ ] Does it use ML/LLM for detection? How?
   [ ] Are detection rules pluggable or hardcoded?
   [ ] Does it map detections to MITRE ATT&CK?

D. AI/LLM USAGE
   [ ] What does the AI actually do? (triage? detection?
       summarization? query? response?)
   [ ] Is the LLM call deterministic or probabilistic?
   [ ] How do they handle hallucination/false positives?
   [ ] Do they measure precision/recall? (Sentinel does - section 10-11)
   [ ] Is the AI a core component or a bolt-on feature?

E. RESPONSE CAPABILITIES
   [ ] Does it have a SOAR/playbook engine?
   [ ] What automated actions can it take?
   [ ] Does it integrate with external tools (firewall, EDR, etc.)?

F. EXTENSIBILITY
   [ ] Is there a plugin/extension system?
   [ ] Is there a REST API with documentation?
   [ ] Can you add custom data sources?
   [ ] Can you add custom detection rules?
   [ ] What license? (MIT/Apache = safe to incorporate.
       GPL/AGPL = copyleft, may force your code open-source.
       Check before integrating.)

G. SECURITY OF THE PROJECT ITSELF
   [ ] Does it handle authentication properly?
   [ ] Does it prevent injection? (Sentinel's section 16-17 principles)
   [ ] Does it fail open or fail closed? (section 18)
   [ ] Does it have its own test suite? How many tests?
   [ ] Does it have known CVEs? (Check the repo's Security tab)

H. WHAT TO EXTRACT vs WHAT TO FORK
   Decision matrix:
   - GOOD to extract: individual parsers, detection rules,
     connector implementations, rule libraries, utility functions
   - GOOD to fork: modules that are cleanly separated and do one
     thing well
   - BAD to fork: entire platforms (you'll inherit their
     architecture decisions, tech debt, and upgrade burden)
   - BEST: study their architecture, adopt their patterns, build
     your own implementation that fits Sentinel's design principles

-------------------------------------------------------------------
PART 8: IMMEDIATE NEXT ACTIONS
-------------------------------------------------------------------

  1. DO NOT throw away the vulnerability scanner.
     It becomes one detector in the SIEM. Your section 12 ranking model,
     section 11 statistical framework, and section 08 database design are the
     strongest parts of the project and should be preserved.

  2. START WITH LOG INGESTION (Phase 1).
     Everything else depends on data flowing in. Build a REST
     endpoint that accepts JSON events, a canonical event schema,
     and 2-3 parsers. This is the bridge between "scanner" and
     "SIEM."

  3. ADOPT OPEN STANDARDS, DON'T INVENT YOUR OWN.
     - OCSF for event schema
     - Sigma for detection rules
     - STIX/TAXII for threat intel
     - MITRE ATT&CK for detection coverage
     - CVE/CVSS - already done (section 13)

  4. LEVERAGE OPEN-SOURCE BUILDING BLOCKS.
     Don't build from scratch what already exists and is battle-tested.

  5. EVALUATE AiSOC AND SIMILAR PROJECTS using the checklist in
     Part 7. Extract patterns and components, not entire platforms.

  6. ADD THE MISSING REPORT SECTIONS listed in Part 3.

-------------------------------------------------------------------
SUMMARY
-------------------------------------------------------------------

Sentinel today is a well-engineered vulnerability scanner with
statistically rigorous detection evaluation, production-grade
security engineering, and unusual intellectual honesty about its
own limitations.

It is approximately 5-8% of a SIEM by capability coverage - but
the 5-8% it has is better-built than most of the 95% it's missing.

The path from scanner to SIEM is not "add more detectors." It is
build a new ingestion, correlation, and response layer around the
existing scanner, with the scanner serving as one input among many.

Your existing strengths - the ranking model, the statistical
framework, the database design, the security engineering -
transfer directly and give you a foundation most SIEM builders
don't have.

The first concrete step: build a log ingestion API and a canonical
event schema. Everything else follows from data flowing in
continuously rather than one audit at a time.

-------------------------------------------------------------------
END OF REPORT
-------------------------------------------------------------------
```
