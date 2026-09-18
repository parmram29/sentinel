# Scanner fixtures (3.15)

These pin `scan-parse.ts` against the output formats it must read. There are two
kinds, and the difference is the whole point.

## Synthetic (`*-synthetic.xml`, `*-synthetic.txt`)

Structurally faithful samples, written from the documented nmap/nikto formats
rather than captured from a run. They drive the EXACT-assertion tests: known
ports, known services, known severities. They prove the parser's logic is
correct against a document whose answer we already know.

They are NOT proof that the parser handles what a real nmap on your machine
emits. A parser that has quietly stopped matching looks identical to a clean
host, which is the worst failure mode a security tool has.

## Real (`*-real.xml`, `*-real.txt`)

Output captured from an actual tool run. Until you drop a real capture in, these
files say `PLACEHOLDER` and the structural test in `scan-parse.test.ts` skips
itself (a skipped check must never look like a passed one). Once replaced, that
test asserts the honest invariants a real capture can prove: the document parses,
open ports come back well-formed, and every finding carries a host, a port, a
CWE and the `scanner` detector.

### Capturing on Kali

```
nmap -sT -sV -oX - <host you are authorised to scan>  > eval/scan-fixtures/nmap-real.xml
nikto -host http://<host you are authorised to scan>  > eval/scan-fixtures/nikto-real.txt
```

Authorised targets: your own Kali box, another machine you own, or
`scanme.nmap.org` (the host nmap provides expressly for legal test scans). Never
point these at infrastructure you do not own or have written permission to test.
