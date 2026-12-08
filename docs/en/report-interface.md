# The report and the Manager screen

> How to operate the tool's two screens, and why each control exists.
>
> This document covers the interface from version 1.1.0 on, with what the
> following versions changed. It does not
> repeat what each finding means (that is in the report itself, as tooltips) nor
> the architecture (see `docs/en/`).

## 1. Manager screen (the hosts)

![Manager screen](../Capturas/01_hosts/hosts.jpg)

The first screen: one row per agent.

### 1.1 Host identity

**HOSTNAME / UUID**, **IP** and **FQDN** identify the machine. The UUID is stable
and survives a change of name or address, so it is what ties one host's captures
together over time.

From 1.1.0, **IP and FQDN show every value**, not just the primary one. The first
address is the one used on the route to the server, which is what the server
actually sees; the others appear below it, smaller. The same applies to names:
`/etc/hosts` aliases and reverse DNS come in as extra lines.

**Why it matters:** the same host shows up under different names in different
systems (inventory, ticket, firewall). Showing one name hides half of what ties
the machine to the report.

### 1.1.1 Top bar, header and labels

Every screen and the report share one stylesheet and one top bar, full width
and sticky, so changing screens does not move it. On Hosts the table header
stays under the bar, the distro badge sits above the UUID, IP and Last Seen
use a smaller font and collapsed rows are 28 px high. The label filters
(environment, criticality, owner) list the values in use; with no label on any
host, a notice says where to add them (label icon on the host row).

### 1.2 Severity

One cell with the four counters side by side: Critical, High, Medium and Low from
the **latest capture**. Zero stays visible, only dimmed. A counter that
disappears leaves the operator unable to tell zero from a screen that stopped
reporting.

### 1.3 The "Agent: presence and rhythm" block

Four columns under one label, because they answer one question:

| Column | Answers |
|---|---|
| **Last Seen** | when the last capture arrived, local time and UTC |
| **Next / cadence** | when the next one is expected, from the agent's own cycle |
| **Uptime** | how long the host has been up, and how long the agent has collected |
| **Agent status** | whether the agent spoke to the server within the expected interval, and how long ago |

The status is the **agent's**, not the host's. A host can be up with the agent
mute, and that is precisely the interesting case: so the column says "agent
active" or "agent silent", not just a colour.

**Cadence.** Below the next contact, the Next column shows the cadence the
agent reports ("captures every 1h", "on request only", "captures every cycle")
and leads to the page that changes it, for that agent or for all: capture every
N seconds (0, or 60 to 604800) and idle mode on or off. The change goes into the
command queue like the other actions; the agent validates it again, writes
`daemon.capture_every` and `daemon.idle_mode` to its own `config.yaml` (only
those two lines, with an atomic replace and a check of the new text before
writing) and reloads. The outcome shows in the Command log.

### 1.4 Action column

Five icons: open the report, previous captures, request a capture now, test
scenario (lab only) and restart the agent. Beside them, that agent's command
queue count, clickable.

Below the icons, the state of the last command, in stages.
Above the stages, one sentence says what the agent is doing now or what happened
last ("Agora: cenario de teste em execucao no agente, desde 14:02:10 (ha 40s)";
"Ultimo pedido: reinicio do agente foi concluido as 11:06:29 (ha 38m). Nada em
execucao agora."), so an old outcome is not read as the current state.

The action icons send the request by POST: opening the action address in a tab,
or from a third-party page, queues nothing. The test scenario, the agent restart
and clearing the queue ask for confirmation first; the scenario dialog says it
runs only on a disposable lab host, that it plants artifacts and a demo kernel
module (the kernel stays tainted until the next boot) and that, on a host with an
active EDR or antivirus, it fires that product's alerts. After the action the screen
returns to where it was, with a notice of the outcome.

The scenario duration comes from the server configuration: `server.chaos_duration`
(default 90 s) and, per agent, `server.chaos_duration_per_agent`. The scenario
banner changes colour as the round moves on (blue waiting for the agent, yellow
setting up, orange active, green finished, red failed, grey cancelled); the banner
tooltip and the Scenarios screen carry that legend.

### 1.4.1 List filters, sorting and OpenSCAP

Above the list, filters by status (online, offline), severity (critical, high
or above, medium or above, with findings) and a search over name, IP and FQDN;
a click on a column header sorts by it, again reverses. Pinned hosts stay on
top; moving a row by hand turns column sorting off. Filters and sorting are
kept in the browser.

Two Action icons serve OpenSCAP: one requests an evaluation with the default
profile of the server (with confirmation; the agent runs it at the next
check-in) and one opens the host **Compliance** screen.

### 1.4.2 Compliance screen

The screen of one host shows that host under the header, with a link to its
report. At the top, a profile selector and "Avaliar agora", off while a
request is waiting or running, and the requirements box: what the agent
reported as present and, for what is missing, the install command for the host
distribution; with everything present the box is collapsed. A failed request
appears in red with the exact reason and the instruction.

Below: the compliance rate of the last round (passed over passed plus failed)
with a bar and cards, rules outside the profile as a note; drift against the
previous round of the same profile, one line when nothing changed; the failed
rules in a table (severity, domain, title with the ID, seen running) with
search and filters; and the rounds, with coloured counts, a profile filter and
the remediation scripts, named
`openscap-correcao_<host>_<YYYYMMDD-HHMMSSZ>_<uuid>_rodada-<n>.sh`.

The **Capabilities** screen has a "Collections that need packages" column:
OpenSCAP (`oscap`, SCAP content) and YARA, present or missing, with the
command for the host.

### 1.5 Resizable columns

Every column has a **draggable divider** on the right edge of its title. The mark
highlights on hover and the cursor changes to the resize cursor.

**Row order.** Each row has, next to the host name, controls to pin it to the top
(📌) and to move it up and down (▲ ▼). The order is kept in the viewer's browser.
The table refreshes itself every 30 s without reloading the page, keeping the
order and the scroll position; the time of the last refresh is shown next to the
agent count.

### 1.6 Calendars: Timeline and Captures / Collections

![Timeline calendar](../Capturas/02_linha_do_tempo/calendario_todos_os_hosts.jpg)

![Captures / Collections, one day](../Capturas/03_capturas_coletas/dia_horas_e_lista.jpg)

Two buttons in the navigation bar open month calendars, and the same two buttons
exist inside every host (in the report bar), already filtered to it. Above the
month, a selector switches between all hosts and each host.

Both use the same colours: the day border takes the colour of the highest
severity, and the strip shows the composition by severity (C critical, A high,
M medium, B low). Info is left out: it is inventory and appears in every capture.

**Timeline** ("Linha do tempo") opens on the calendar of **findings and
discoveries**. Each day shows the distinct findings (the same finding on the same
host counts once per day), how many are new (the first time that host shows that
finding) and how many other events happened. Clicking a day opens the list of
that day's events, the same list as before, with the sequence reading on top; a
reading repeated on every capture appears once, with "seen N times". The day list
has on top the same 24-hour strip as the other calendar, counting the distinct
findings of each hour; clicking an hour narrows the list, and type filters keep
the day and hour. The same event repeated on every capture (same type, host,
subject, severity and PID) takes a single row, at its first occurrence, with
"visto N vezes, de HH:MM:SS a HH:MM:SS" (seen N times, from ... to ...);
clicking it lists the times, each one leading to the capture it came from.
The window buttons (15min, 1h, 6h, 24h) still lead to the
recent list.

**Captures / Collections** ("Capturas / Coletas") counts captures per day.
Capturing is the agent obtaining data from the host; collecting is the server
receiving what was captured, and the gap between the two moments is the
collection delay. Day marks: Δ for captures whose composition changed against the
previous capture of the same host, ≠ for captures whose total departs from the
host's usual value (the most common one in its latest captures, up to twelve
within the previous 24 hours, leaving out test scenario captures and needing at
least three to compare), and ⚠ for gaps, intervals with no capture much longer
than the host's recent typical interval. Counting captures rather than hours
lets a new state become the usual one within a few captures whatever the
cadence; and when the cadence changes (switching to idle mode, for example),
only the first captures at the new cadence are marked as gaps. In the all-hosts view, the day says how many hosts
have something to look at. The three marks only look at Medium-or-above findings:
Low ones vary with the host's normal activity and, if they counted, almost every
capture would be marked. They stay in the strip and, in a group, appear as a
range ("Low from 4 to 23"). Every piece of the strip and every mark says in words
what it counts on hover, and the "?" next to the legend, the hours and the Marks
column explains how to read them. In the list, the Marks column gives the detail:
what changed ("Critical 2->3"), what the host's usual value is and how long the
gap lasted.

Clicking a day shows a 24-hour strip with the number of captures per hour, in the
same colours; clicking an hour narrows the list. In the list, identical
consecutive captures collapse into one line ("N identical captures", first to last
time), which opens on demand; a capture that changed, or that follows a gap,
always starts a new group. Each capture links to its report and to its event
list.

### 1.6.1 Timeline filters, pages and clicks

A bar under the top menu stays visible while scrolling and filters by host,
severity and a search over command, path and user, keeping the chosen window.
The table shows 50 rows per page. Each card of "Leitura da sequencia" names
the hosts of the conclusion, each linking to its timeline and its latest
capture in the window; a card with one host and a row that came from a
capture open that capture on click.

With "all hosts", the Captures calendar ends with one collapsed block per
host: number of captures in the month, worst severity seen and a shortcut to
the latest capture; inside, links to the calendar and to the timeline of that
host.

### 1.7 Language, help and error pages

The menu of every screen carries **PT | EN**: the chosen language is kept in a
cookie (`si_lang`) and applies to the menu, the action notices, the error pages,
the Manager column labels, the cadence page and the executive report. `?lang=en`
in the address, `general.language` in the server configuration and the browser
language also work. Text not yet translated stays in Portuguese.

The server help bubbles **?** open by click, Enter or Space and close with ✕ or
Esc. Errors (invalid identifier, missing page, refused action) come inside the
frame of the screens, with the menu to go back.

## 2. Report (per agent)

![Report, Findings tab](../Capturas/07_relatorio/achados.jpg)

### 2.1 Top bar

**Manager** button (back to the host list), the stamp of when the capture was taken
and how old it is, navigation between captures, the download button, and the
same commands as the previous screen for that agent.

Above it sits the same menu as the server screens (Hosts, Timeline, Captures /
Collections, Queue, Command log, Scenarios, Capabilities). On the report bar, the
**Detail of all processes** switch chooses what the screen renders: by default
only the detail of processes with a signal, because the report exceeds 10 MB and
most of it is detail of routine processes. The downloaded file always carries the
complete detail. When a `chaos_maker` process was alive in the capture, an orange
banner at the top of the report says so; the report does not separate which
findings came from the test.

**Navigation between captures.** Four controls: previous capture (older), next
(more recent), jump to the latest, and the current position as "capture N of M".
The count is chronological, oldest to newest, which is how a timeline reads; the
database returns them the other way round.

An arrow with nowhere to go stays **visible and dimmed** rather than
disappearing. The edge of the collection is information: an arrow that vanishes
changes the width of the bar and leaves the reader unsure whether they reached
the end or the screen broke. With a single capture there are no arrows, but the
count is still stated, because "capture 1 of 1" is also an answer.

**Capture type.** Next to the count, a badge says what kind of capture is on
screen: "completa" (the agent's normal cycle), "cenario de teste" (test
scenario, highlighted) or "ociosa" (idle-mode heartbeat). Each arrow's tooltip
says what kind of capture it leads to, so you can decide before clicking. A
capture is a test scenario capture when the agent saw `chaos_maker.sh` running
during it, whether the scenario was started from the button or by hand: its
findings were planted on purpose. A capture stored before the type existed shows
"tipo nao registrado" (type not recorded) and is not presumed complete.

**Downloading the report.** The floppy icon delivers the report as a **file**,
named `sys-inspector_<host>_<YYYYMMDD-HHMMSS>.html`. The timestamp in the name is
the **collection** time, not the download time: whoever receives the exhibit
needs to know which moment it describes without opening it.

Three properties matter:

- **It is always the complete version.** An exhibit whose content changed
  depending on who clicked could not be attached to any case.
- **It is the same build as the screen.** File and page come from one code path,
  so the attached exhibit is the exhibit that was read.
- **It carries no navigation bar.** That bar points at a server the reader of the
  case file cannot reach, and a dead button in a forensic document is worse than
  no button.

The download is also on the **History** screen, in its own column, so any
capture can be downloaded without opening it first.

The report lives on the **server**, not on the agent. This is not convenience:
an agent writing to the inspected host would contaminate the target, the agent
encrypts with the public key and **cannot read** what it collected, and the agent
has no web server, only outbound calls, so a download would mean opening a port
on the most privileged process of all hosts.

**Executive report.** The 📄 button of the bar opens the executive page of the
capture: the host status in one sentence, the count by severity, the findings
that call for action with what to do and what the action destroys, whether the
host calls for memory acquisition before containment, the capture integrity and
what was not measured. The page prints on a white background and points to the
technical report.

**Detail on demand.** In the reduced view, the detail of a process without a
signal comes from the server when its row opens; if the fetch fails, the panel
says so. The downloaded file stays complete.

**Between captures.** At the top of the Findings tab, a block says what the
probes saw outside the capture window since the previous capture, according to
the agent probe mode (`daemon.probe_mode`): capture only (nothing observed, and
the block says so), hybrid (the security events, each with its own time) or
continuous (connections too, and disk and files summed per process). The ones
that fired a trigger come first, in orange. When the capture came from an
escalation, an orange banner gives the rule, the event, the position in the
chain ("1 of 3") and whether the ceiling was hit. Events dropped by the kernel
because the buffer was full are counted.

### 2.2 Show / hide inventory

The three top blocks (System, Storage Topology, Network Topology) collapse with
the **SHOW INVENTORY / HIDE INVENTORY** control.

**Why it exists:** those blocks take half the usable height and barely change
during an analysis, while the process tree, which is where the work happens, was
squeezed. The state is remembered by the browser, so someone working in the tree
does not have to collapse it on every report they open.

The inventory opens collapsed. Next to the control, one line summarizes what is
inside: operating system, kernel, number of disks and of interfaces; a field
without data shows as "nao informado" (not informed).

### 2.3 Tabs

![Finding with the referral for analysis](../Capturas/07_relatorio/achado_encaminhamento_para_analise.jpg)

**Findings** (what is wrong), **Processes** (who executes), **Vulnerabilities**,
**Collection and Custody**, **Controls and Response** and **ATT&CK** (which technique). The "HOW TO READ" strip
follows the six tabs in the order they appear, and each step opens its tab.

Each finding carries, under its target, one button per tab where the same case appears: Processes and
Vulnerabilities through the processes of the finding, Collection and Custody through the capture, Controls and
Response and ATT&CK through the technique. A destination with no link for that finding is greyed out, with the reason
in its tooltip (finding without a process, finding without a technique). Each tab has the way back: the
vulnerability row and the controls row lead to the findings, and the technique card leads to its controls.

The Findings tab opens with a summary: how many findings, how many point to a process, how many cite a technique (and
how many distinct techniques) and which collectors they come from. A finding whose collector did not declare the
confidence shows "confidence not declared", in grey. The ATT&CK tab opens with the summary (techniques, tactics, how
many linked to a process and how many with a published control or response) and with a compact matrix: the tactics in
columns, in kill chain order, and the techniques of this capture in each column, coloured by the highest severity;
clicking leads to the card. Each card says how many D3FEND defenses, NIST SP 800-53 controls and CIS safeguards the
technique has, and the collapsed "Catalog source" block says where name, tactic and description come from. Priority and
severity (Vulnerabilities) and state (Collection and Custody) show as coloured pills, keeping the text; the Controls
and Response tab shows one card per technique, with the buttons in the header, the response on one side and the
controls on the other. Every jump button has the same style, and the destination keeps an outline after the jump.

The cards of the Controls and Response tab start collapsed, one line per technique: the identifier, the name, how
many D3FEND defenses, NIST SP 800-53 controls, CIS safeguards and CSF 2.0 subcategories it has, and the jump buttons.
A card opens when its line is clicked or when a button in another tab leads to it; "Expandir todas" and "Recolher
todas", at the top of the tab, open or close all of them. In every tab, what explains the tab (sources, criteria,
standards, the LGPD reference) sits at the top, collapsed, and the content comes after: "Normas e base de cada uma" in
Collection and Custody, "Fontes e criterio" in Vulnerabilities, "LGPD" and "Fontes e atribuicao" in Controls and
Response, "Fonte do catalogo" in ATT&CK.

The **Visao em 3 camadas** button, in the report bar, opens the page `/normas/<uuid>?capture=<id>` in a new tab, with
the capture in three columns: the technical fact (findings with ATT&CK technique and PID, vulnerabilities with an
action priority, with CWE when the KEV catalog gives it), the response (D3FEND defensive techniques by tactic,
recommendation and referral of each finding, version that fixes each package) and custody and governance (collection
requirements measured in the capture, NIST SP 800-53 controls, CIS Controls and CSF 2.0 subcategories, the LGPD
reference). Clicking an item highlights, in the three columns, what links to it by technique (a sub-technique also
links to its parent), by process or by CVE; clicking again, Esc or "Limpar" clears it. A fixed bar at the top says what is selected, by which
link and how many items each layer has; "So ligados" hides the rest, and each column scrolls to its first linked item.
The clicked item has its own colour, distinct from the items linked to it. Findings with the same technique, the same
recommendation and the same referral show once, with their PIDs together. In the third column, the LGPD reference sits
at the top, collapsed; then come the touched controls and, collapsed, the collection and custody of the capture. What
the tool does not measure is
written as such: SCAP compliance, SSVC and the link to NIST SP 800-61, for which there is no published mapping.

The **Pacotes / SBOM** button, in the same bar (and the "Ver todos os pacotes e baixar o SBOM" link, in the
Vulnerabilities tab), opens the page `/pacotes/<uuid>?capture=<id>` in a new tab: the full inventory of the capture,
with a summary at the top (total, in use, with CVE, listening and the signing keys) and one line per package with
version, architecture, vendor, signing key, processes using it (link to the process in the report), listening
addresses, CVEs (link to the line in the Vulnerabilities tab) and license. The page has search, the "Em uso", "Com CVE",
"Sem assinatura" and per-key filters, sorting by each column title and the **SBOM CycloneDX** and **SBOM SPDX**
buttons, which download the inventory as a JSON file (CycloneDX 1.5 or SPDX 2.3) through
`/sbom/<uuid>?capture=<id>&formato=cyclonedx|spdx`, with the host name and the collection time in UTC in the file name.
The downloaded report also carries the collection time in UTC in its name. A capture without the package inventory
(agent older than the collector, or collector disabled) answers that there is nothing to show.

The **Fontes** screen, in the server menu (`/fontes`), shows each base the server uses to cross the captures (OVAL,
EPSS and KEV; the CTID mappings, the NIST OLIR workbook and D3FEND): items, date of the published content, when it was
obtained and how many days ago, SHA-256, origin (downloaded or imported) and attribution. A missing type shows the
command that brings it. The screen only shows; downloading and importing are still done on the server, by command. In a test scenario capture, the scenario check comes collapsed, with the verdict on
the title line, and opens by itself when a generated artifact was not detected.

A finding that concerns a process carries a **View process** button, which jumps
to it in the tree and highlights it. This happens in two cases: when the finding
**names the PID** (writable-and-executable memory, hidden process, thread count
divergence) and when the **reported path** is being executed by some captured
process.

If the process is no longer in the capture, the screen **says so** and suggests
looking in the agent's history, instead of simply not reacting. Absence is an
answer.

A finding that is not about a process (a kernel module, a file, a pattern
seen across hosts) still carries **no** button, and that absence informs as well: there is
no process to go to.

In the **Findings** tab, an active filter (severity or technique) stays in a
yellow pill at the top, which removes it on click; a filter that leaves no finding
says so ("Nenhum achado Critical nesta captura"). Structured evidence (paths,
modules, memory regions) is shown as a table. A finding that calls for a reaction
says, below the recommended action, what that action destroys: killing the
process erases its memory; unloading a module removes the rootkit code from
memory; stopping a unit runs its `ExecStop` and may rotate the log; disabling an
account may warn the attacker; deleting or moving a file destroys the inode and
the timestamps. When there is a memory or hidden-process finding above Low, the
top of the tab states that the host calls for memory acquisition, with the PID
and the region. The notice says to copy the memory of those processes before
isolating, killing or rebooting, notes that a writable and executable region
can be normal in programs that compile at run time (browsers, Java, Node.js),
and is born collapsed with more than 3 reasons. The "Prioridade (clique para
filtrar)" label sits above the severity chips.

The **ATT&CK** tab carries the number of techniques in its label ("ATT&CK (7
tecnicas)"). Each technique leads to the findings that cite it and, when they name
a process, straight to the processes in the tree; the card border has the colour
of the highest severity among those findings.

The **Vulnerabilities** tab crosses the packages installed on the host (the
inventory the agent sends with every full capture) with the SUSE or openSUSE OVAL of
the product, the EPSS and the KEV catalog stored on the server. Each row is a CVE:
priority, severity, CVSS (4.0 when the source has it, else 3.1), EPSS, KEV (with the
CWE the catalog gives), package with the installed and the fixed version, and the use
in this capture: how many processes, whether they run the binary, whether they still
map the removed copy of an updated file and whether any of them listens on the
network, with the address. **Show process** jumps to the tree. Quick filters: in KEV,
in use, listening. The priority is a rule of the tool, written in the "Sources and
criterion" block: immediate (in use and with exploitation recorded in KEV or EPSS of
0.1 or more), high (in use with CVSS of 7 or more, or in KEV), plan (the rest, with a
published fix). Packages with a version lower than the fixed one but signed by a key
other than the one the product OVAL expects stay in a collapsed "to check" block,
without an action priority. The same sources block says where each datum came from
(product, content date, origin and SHA-256) and carries the attribution each source
asks for. Without a stored source, or for a distribution without OVAL, the tab says
why and the label shows "(not evaluated)", never zero.

The vulnerability data is not shipped in the package: the server downloads it on
command (`--vuln-baixar opensuse.leap.15.6`) or imports a file (`--vuln-importar FILE
--vuln-tipo oval --vuln-produto opensuse.leap.15.6`); `--vuln-situacao` lists what is
stored. The host SBOM, in CycloneDX and SPDX, comes from the same inventory.

The **Collection and Custody** tab measures, in this capture, what the collection
and custody standards ask for: equipment identification, instant and clock drift,
integrity and chain of custody, order of volatility and losses, outcome of each
collector, record of the method, minimal change to the host and record of who
accessed the evidence. Each requirement shows one of three states (met in this
capture, with a problem, not measured), with what was measured and the standards
that ask for it (RFC 3227, ISO/IEC 27037, 27042 and 27043, NIST SP 800-86 and 800-92,
Brazilian CPP arts. 158-A to 158-F), each with the section or article and the
excerpt. It is technical evidence of the capture, not a statement of legal
compliance.

The **Controls and Response** tab links each ATT&CK technique of the capture to the
response and to the controls, only through mappings published by the owners of each
base: the response through MITRE D3FEND (defensive technique, tactic and the artifact
that links it to the technique), the NIST SP 800-53 Rev. 5 and CIS Controls 8.1.2
controls through the Center for Threat-Informed Defense mappings and, through the
800-53 controls, the NIST CSF 2.0 subcategories and the ISO/IEC 27001:2022 and PCI DSS
items NIST links to them. The link says the control mitigates the technique, not that
the host meets it. Without its own link, a sub-technique uses its parent's, and the
screen says so. Each base has three possible answers: linked, "the base cites the
technique with no control linked" and "the base does not cite this technique"; a base
not stored on the server is "not evaluated". LGPD (the Brazilian data protection law)
has no published mapping from ATT&CK: its collapsed block lists the security and
incident notice articles (arts. 6, VIII, 46, 48 and 49) as the tool's own reference,
for hosts that process personal data. In the response column, the D3FEND tactics follow the matrix order
(Model, Harden, Detect, Isolate, Deceive, Evict, Restore), each with what it means, and each defensive technique,
control or safeguard takes its own line. The bases are not shipped in the package: the
server downloads them with `--controles-baixar` or imports a file with
`--controles-importar FILE --controles-tipo {ctid_80053,ctid_cis,olir,d3fend}`;
`--controles-situacao` lists what is stored. The "Sources and attribution" block gives
the date, origin, SHA-256 and attribution of each base.

### 2.3.1 Context lines, finding cards and ATT&CK

The Namespaces line lists which namespace types were compared with PID 1 and,
on PID 1, their identifiers. Capabilities has a "?" explaining CapEff,
NoNewPrivs and Seccomp. A finding card shows the target (PID, path, unit) on
its first line, cut with an ellipsis when long. The ATT&CK tab puts the MITRE
link on the first line of each technique and a short legend above the matrix:
columns are tactics, squares are techniques, the border colour is the worst
severity of the findings that cite it.

### 2.4 Process tree

![Process tree](../Capturas/07_relatorio/processos_arvore.jpg)

- **Its own scrolling**: the tree scrolls inside its own box, in both axes, and
  the column header travels with it. The page itself does not scroll.
- **Resizable columns**: the same draggable divider as the Manager screen.
- **COMMAND TREE wraps to three lines**, so the argument at the end of a command
  line is not hidden behind an ellipsis. That is often where the path the binary
  was launched from lives.
- **ALERTS uses two lines** when there are many signals.
- **ALERTS shows the signal names**, not the bit-field number: up to two names and
  "+N" for the rest, in a font smaller than the icons. The number stays in the
  tooltip, with the explanation of each signal, and the "?" of the table carries
  the legend.

### 2.5 Process detail panel

![Process detail](../Capturas/07_relatorio/processo_detalhe.jpg)

Clicking a row opens the detail. **Every block always appears**, even with no
data:

| Block | When empty, it says |
|---|---|
| Executable Provenance | "no binary on disk (kernel process, or unreadable path)" |
| Process Ancestry | "no ancestor captured in this window" |
| Probe Signals | each field with "nada encontrado" (nothing found), or "not captured" |
| Security Forensics | "no security reason fired for this process" |

**Why the tool insists on this (decision D-020):** an omitted field makes the
reader infer, and the two possible inferences lead to opposite places: "the host
did not have it" versus "the tool did not look". The second invalidates any
conclusion drawn from the absence. So every field appears, in one of three
states:

- **a value**: collection looked and found it;
- **"nada encontrado"** (nothing found): looked and found nothing. The absence here is an
  observation, not a failure;
- **"not captured"**: this capture did not produce the field, which usually
  happens with a report generated by an agent older than the version that started
  collecting it. Nothing can be concluded from that absence.

The Probe Signals block also carries the names (folder/name) of the files
removed and renamed, the file times changed (`utimensat`), the files emptied or
cut (`truncate`) and the special files created (`mknod`); when the program acts
through a descriptor, like `touch` and `truncate`, the descriptor shows instead
of the path. The command of a process that ended before the capture carries the
arguments copied by the `execve` probe (up to four, with "..." when there were
more).

In the Probe Signals block, the signals that fired come first, with their
explanation; the others stay on screen, in a collapsed block that says how many
did not fire and how many were not measured, each one also with the explanation of
what the probe looks for. The explanation is the same for every process, so it comes once in the report and fills
the line when the block is opened or when the page is printed. In the Security Forensics block, each reason carries the
explanation of the matching badge below it. Libraries from the system
directories and descriptors without a name (sockets, pipes, anonymous inodes) are
collapsed the same way, with the count in the title; what is out of the ordinary
comes first. The **Fechar detalhe** (close detail) button, in the corner of the
panel, closes it without scrolling back to the row.

### 2.6 Filters and badges

**The network failure badge counts the subtree.** The number next to ❌ sums TCP
retransmits and dropped packets **for this process and every descendant of it**,
including branches that have not been expanded. That is why a parent's badge can
be larger than the sum of the children visible on screen.

The detail panel shows both readings side by side, "Deste processo" (this
process) and "Com os descendentes" (with descendants), and states the total the
badge displays. Without those labels, a parent with badge 7 and detail 0 looked
like a counting error, when it was simply the parent having no drops of its own.

Each detected signal becomes a badge with its own icon in the tree, and the
FILTERS bar has one button per signal. **Every signal has a unique icon** and a
test enforces it: two signals drawn the same way are one signal to whoever reads
the screen, and a forensic report cannot have two different facts looking
identical.

**A filter with no results answers.** A filter matching no process writes on
screen how many processes were examined and that the absence is the answer,
instead of just emptying the tree. From the screen, "no results" and "broken"
used to be indistinguishable, and it was that ambiguity that got a correct
filter reported as a defect.

The notice sits in the document flow and stays until the filter changes, because
it describes the **current state** of the screen and not a passing event.

**A badge filter is exact.** A signal icon isolates the processes that carry that
badge; the search box looks for free text, and the two combine. Clicking the
active badge again turns its filter off, and a yellow pill next to the search box
shows the filter that is on. Each filter button shows how many processes of the
capture carry the signal, and the ones with none are dimmed. Next to the search
box, "Exibindo X de Y processos" (showing X of Y processes). Filter, sort and
reset now respect each other: sorting with a filter on keeps the filter, clearing
the filter keeps the sort, and reset goes back to the tree and removes the
empty-filter notice.

The report controls take keyboard focus (Tab) and respond to Enter and Space.

**History and comparison.** On the agent history screen, a "from / to" selector
compares any two captures, the table header stays fixed while scrolling, and
consecutive identical captures (same risk and same type) are grouped under the
first. With more than 100 captures, a notice says how many exist. In the
comparison, every table has a header, and the processes that disappeared are
shown next to the ones that appeared.

## 3. Reports screen

The **Relatorios** screen (`/relatorios`) gathers the 26 reports and the OCSF
and CASE/UCO exports in seven sections: management, audit and GRC, SOC,
vulnerabilities, operations, forensics and exchange.

- **Filters:** host, environment, criticality, owner, OpenSCAP profile and the
  period in UTC apply to the report of the clicked button. The **Time** filter
  stays on the screen: it shows the cards of one team (Blue, Red, Gray Team,
  Diretoria, GRC, Ops, Pericia) and hides the sections left without a card.
- **Sections:** each one folds from its title, which shows how many reports it
  holds. The **Recolher todos / Expandir todos** button acts on all of them, and
  the state is kept in the browser.
- **Card:** title, what it is for, description, teams (purple pills), standards
  and references (green pills), whether the report decrypts captures or uses
  data in clear, the filters it uses and the format buttons. Reports of one
  capture (executive, comparison, three layers, forensic) open the host page;
  the comparison opens with the last two full captures.
- **HTML report:** header with scope, used and ignored filters, date in UTC,
  version and SHA-256, teams and standards; tables up to 200 rows with links
  to the full CSV and JSON; the PDF comes from the Print button.

## 4. Known interface limitations

Recorded so their absence is not read as oversight.

**Resolved in 1.2.0.** The four limitations listed here up to 1.1.0 are gone: the
report has a download again, the **View process** button now appears on every
finding that concerns a process, navigation between captures moved into the
report bar, and a filter with no results now gives feedback. The record stays
here because it told the truth about the previous version, and an erased history
of limitations is no use to anyone reading an older report.

**Resolved after 1.4.1.** The **capture-level custody record** (digest, link
to the previous capture, signature and fingerprint of the signing key) is shown
at the top of the Findings tab, on screen and in the downloaded report. Up to
1.4.1 it lived only in the database and on the agent's custody screen
(`/custodia/<uuid>`).

**Correction, 2026-11-23.** This list said the comparison between two captures
did not show processes that disappeared. The comparison has shown both the
processes that appeared and those that disappeared since its first version
(August 2026); the line was wrong and was removed.
