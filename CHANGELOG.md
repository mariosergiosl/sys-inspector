# Changelog

All notable changes to the **Sys-Inspector** project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.1.0] - 2026-12-29

This version closes gaps in what the probes observe, keeps captures from
being lost between the agent and the server, and adds the Settings,
Custody and Exports screens, the collection plan and the agent signing
key in the TPM 2.0.

Before upgrading:

- Update the server before the agents.
- Timeline events older than 365 days are deleted minutes after the
  upgrade, except in forensic retention mode. To keep them, set
  `retention.events_max_age_days` to 0, or to a longer period, first.
- With more than 64 agents behind one address, raise
  `network.max_connections_per_address` first.
- Look at the failed count of the Queue screen and correct the cause: the
  first start tries those entries again.
- With `agent_auth_mode: hibrido`, a host that has a valid certificate can
  no longer use the shared token.

### Added

- **Choice of the systemd exemption in the escalation.**
  `daemon.escalation.systemd_exemption` sets how a systemd child that
  becomes root is treated: `pid1` (default, only while it runs the program
  of PID 1), `name` (by the name, with a warning in the agent log) or
  `none`. Global in the configuration and per agent on the server screen.
- **Agent signing key in the TPM 2.0, optional.** With
  `security.agent_key_store: "tpm"` the key is created inside the TPM of
  the host and a copy of its files does not sign on another machine. The
  change is signed by the previous key and shown in the custody chain;
  the captures made before it remain verifiable. Without a TPM the agent
  refuses to start instead of using a file key. `--new-agent-key` creates
  another key. Off by default; update the server before the agents.
- **Approval of a new agent key on the custody screen.** The screen shows
  both keys, where each one is kept and what to check, with a button for
  the administrator; the access record keeps who approved it. The
  captures that waited for the approval say so, also after a later
  change of key, and each capture of the table opens its report.
- **Custody screen for all hosts.** "Custody" is now a menu item, with
  the number of agents waiting for a decision, and the Manager shows a
  notice. One row per agent, with the buttons to approve or refuse the
  new key without opening each host. A refused key does not ask for
  approval again; the command line has `--refuse-agent-key`, and
  registering a refused key asks for `--force`.
- **Settings screen.** The administrator changes the RFC 3161 timestamp,
  the retention, the export destinations and the alerts on the panel,
  without restarting the service. Each section explains what it is, what
  to fill in, where to get each value and how to confirm that it worked,
  with examples and links to the manual, which has walkthroughs for two
  public timestamp services, FreeTSA and DigiCert. A change is checked
  first, asks for the password again, goes to the access record with the
  previous and the new value and can be undone. A shorter retention waits 24 hours and
  can be cancelled until then. The server file is never changed, secrets
  are never typed or shown, and login, port, database, keys and folders
  stay in the file. `settings_screen` restricts the screen or turns it
  off.
- **Collection plan.** Captures of some hosts for a limited time (every
  20 seconds for 2 hours) or once a day for some days, with the space and
  the load estimated before confirming. The plan always ends, can be
  cancelled, survives a restart of the agent and of the server, and shows
  what was lost, which is not made later. Ceilings in `collection_plan`
  and in `daemon.plan_max_load_per_cpu`.
- **Outputs with a queue in the database.** New findings go to a signed
  webhook (HMAC-SHA256), Splunk, Elasticsearch, OpenTelemetry, e-mail
  over TLS, syslog in LEEF or CEF and Graylog. Each destination keeps its
  own place in the queue: a stopped one delays only itself and a restart
  loses nothing. Section `exports` of the configuration, off by default.
- **Read-only TAXII 2.1 collection** with the findings in STIX 2.1, at
  `/taxii2/`, with the token of the read API.
- **Exports screen.** Every format to download, for one host or for all,
  and the state of each automatic output. An "Export" button leads there
  from the screens with something to download.
- **Comparison screen where everything opens its detail.** The two
  captures, the summary cards, each process and each finding are links;
  a process that vanished opens in the older capture. The signals of a
  process are written out, kernel threads are named as such, and two
  filters hide them and what has no risk. A button swaps the captures,
  and a notice says when they are out of time order.
- **Whole network in the Network Topology block.** Every address, route
  and ARP neighbor with its MAC, inside a scrolling box. Captures
  already stored show it too.
- **Meaning of each privilege of a process.** The Capabilities row of
  the process detail says, inside the block, what each capability
  allows and what the values of CapEff, NoNewPrivs and Seccomp mean.
- **Vulnerabilities of Fedora, Amazon Linux 2023, RHEL 10 and SLE
  Micro.** Fedora and Amazon Linux are read from the updateinfo.xml of
  their repositories, checked against repomd.xml. RHEL 10, Rocky 10 and
  AlmaLinux 10 come from the Red Hat CSAF VEX archive, read as a stream
  in blocks of 1 MB, checked against the published SHA-256 and stored
  reduced; the reduced file can be imported in a server without
  internet. SLE Micro 5 and 6 and Leap Micro 5 use the SUSE OVAL. The
  server needs the zstd program for Fedora and RHEL 10. Without a CVSS
  score, the severity of the vendor decides the priority.
- **Ubuntu kernel vulnerabilities.** The OVAL tests over the running
  kernel, and over the version calculated from its release, are now
  evaluated: on Ubuntu 24.04, 22,529 definitions left without an answer
  became none. A vulnerable package with no fix published is listed as
  "no fixed version", up to 1,000 rows on the page; the rest is counted
  there and listed in the vulnerability report.
- **Load test tool.** tools/simulate_agents.py sends synthetic,
  encrypted and signed captures as any number of agents and prints the
  delivery rate, the response times and the errors.
- **Navigation by calendar.** "Linha do tempo" and "Capturas / Coletas"
  became two tabs of one menu item, "Calendario", that keep the host
  filter; the main button is now "Manager". The host report and the
  executive report show where one is (host, day, hour and capture, each
  a link), a field to open the capture of any date and time, and the
  buttons "Comparar" (with the previous capture) and "Antes do cenario"
  (with the last capture before a test scenario). The list of a day
  starts with its most severe capture and each test scenario, with the
  link to its report and the comparison with the capture before it,
  and each row compares with the previous capture of its host.
- **Path of touch and truncate by descriptor.** futimens (used by
  touch) and ftruncate act through a descriptor, and the event said
  only "descritor N". Both probes now read the path from it, up to 8
  folders, marked with "..." when cut. The CO-RE probe crosses mount
  points; the BCC probe stops at the root of the mounted file system
  and marks the path as cut.
- **Packet socket inside a user namespace of its own (rule AM-001-L5).**
  A process in a user namespace other than the host's that holds an
  AF_PACKET socket is High when it has a common user's UID on the host
  or changed namespace during the capture. Read from /proc at capture
  time, with no new probe. The detection set is now 2026.12.8, with 18
  modules (this one and the five below).
- **Reads and writes that do not go through vfs_read.** The CO-RE object
  goes from 44 to 85 probes: vector operations (readv, preadv, writev,
  pwritev), AIO, io_uring, the calls open, creat, openat2, fchmod and
  fchmodat2, and seven fexit alternatives that replace a probe where the
  kernel allows. Up to 78 run at once. Measured on 12 distributions, from
  kernel 5.3 to 7.3.
- **Program with the name of a kernel thread, and program that runs only
  from memory.** Two findings: a process shown as [kworker/u8:3] that has
  an executable (T1036), and one whose executable is an anonymous memory
  file (T1620). The memory copy that runc and crun make of themselves is
  left out.
- **Three performance findings.** Processes held by a program that
  inspects the files opened by the others; a disk that answers much more
  slowly than the others of its kind, with WWID and LUN; and memory that
  grows between captures until the program is restarted. The disks of
  the report show their average response time during the capture.
- **Setuid or setgid file outside any package (rule AM-001-L3).** Once a
  day per host, the agent walks the program and temporary folders
  (not other file systems, not container layers, at most 120 seconds;
  a partial scan is retried in 10 minutes) and reports each file with
  the bit that no package owns: High in a folder common users can
  write, Medium elsewhere. The list stays in every capture until the
  next scan.
- **Connections open before the capture.** The probes only see a
  connection made during the capture. At the end of it the agent now
  reads the established outgoing connections of each process, shown
  apart in the process details, and the rules for a program in a
  temporary folder and for a reverse shell use them. A program in a
  temporary folder is one finding, with the commands that started it in
  the evidence, and not one per process.
- **Reference machine.** Each host can be compared with a capture of a
  reference machine chosen in the panel (who chose it, when and the
  digest of that capture are kept and checked). One line per kind of
  data: packages, listening ports by program and port, enabled
  services, local accounts and scheduled tasks, with the count and the
  list. The agent now collects the enabled units, the accounts without
  the password field and the cron files with their SHA-256.
- **Capture checked against the kernel records.** Every process alive in a
  capture that started between the previous capture and this window must
  have the execution record the probes keep outside the window. One with
  no record, and no events dropped by the kernel, is a Low finding; with
  dropped events the check says it cannot conclude. Children created by
  fork and programs that daemonize count as explained. The agent now
  stores the start instant measured by the kernel (start_epoch).
- **Timeline inferred from the series of captures.** On each capture the
  server compares it with the previous one of the same agent and adds to
  the timeline what only that comparison shows: a process that ended, a
  process whose command line or executable changed, a finding that
  stopped showing. Each event says it is inferred and shows the interval
  between the two captures instead of a measured instant.
- **Privileged container.** The agent now reads the capability bounding
  set (CapBnd). A container process with the bounding set of PID 1 of
  the host and Seccomp off, which is --privileged even when the
  container runs as a common user and CapEff is zero, is a Medium
  finding per container; the agent's own container is named. Partial
  power (one high capability more, or only Seccomp off) is Info.
- **Root process with no mediator (rule AM-001-L1).** A root process (real
  or effective UID) that carries a common user's loginuid, with no sudo,
  su, pkexec or other setuid program of a package between it and the
  login, is now a High finding with T1068. An orphan adopted by systemd
  is Info, because the orphan of a legitimate sudo looks the same. What the
  login service itself runs as root before the session, such as the messages
  of /etc/update-motd.d, is one Info finding with the list. The
  local ATT&CK catalogue has 35 techniques.
- **Program run from a temporary folder.** A program running from /tmp,
  /dev/shm, /var/tmp or /run/shm was only a badge on the process tree.
  It is now a Medium finding, High with an outgoing connection off the
  host or with the file gone, also for a process that ended during the
  capture; a script handed to a shell carries T1059.004.

- **A step of the test scenario for each technique detected on a
  process.** `chaos_maker.sh --atomic` gained 11 steps (T1003.008, T1036,
  T1055, T1068, T1222.002, T1548, T1555, T1555.003, T1574.006, T1611 and
  T1620): 15 of the 31 techniques the tool detects have a step, against 4
  before. The steps only touch what they create, and the files of
  passwords and keys they read are fake. The other 16 would need a change
  in the host or several captures; the coverage screen says so, and the
  automatic tests prove each one with simulated data.

### Changed

- **Timeline events older than 365 days are deleted.** Nothing removed
  them, and the database only grew. The period is
  `retention.events_max_age_days`, also on the Settings screen: 0 keeps
  them all, and forensic mode deletes none. The cleanup starts minutes
  after the upgrade and cannot be undone: to keep older events, write the
  period in the file before upgrading. Captures, signatures and the
  custody chain are not touched.

### Security

- **Scripts of a temporary folder that a common user could hide.** Eight
  options before the script, a long path or another way of writing it
  (`/./tmp/x.sh`, `/proc/self/root/tmp/x.sh`, a relative path), or an argument
  with a space or `;` left `bash /tmp/x.sh` without a finding. The path is now
  compared in its direct form and the arguments one by one; a line that
  arrived cut is read whole in `/proc` while the process is alive, and of one
  that has ended the script is the first file the interpreter opened, which the
  finding says. That file may be data, so alone it is not a High finding when
  it is gone. Such a script also asks for a capture between captures. Very long
  command lines are examined up to a limit per user, and the report says how
  many went past it. A file that an option makes the interpreter execute
  (`node --require`, `ruby -r`, `awk -i`, `java -javaagent:`) counts too.
  `python3 - /tmp/file`, which runs nothing from `/tmp`, is no longer a
  finding, nor is a script inside a container reported as removed because it is
  not on the disk of the host.
- **Arguments of a command that a common user could hide.** The probe read
  them when the program asked for the execution, and a page that was not in
  memory at that instant came out empty, without a notice: the script of a
  temporary folder run by an interpreter gave no finding. The arguments of an
  executed program now come from its own memory, where the kernel has already
  copied them. The same goes for the paths of files, the name of a memfd, the
  address of a bind and the options of clone3, read from the copy the kernel
  made. What still cannot be read is said in the process and in the report,
  as "[?]" or "(path not readable)". It existed in 2.0.3.
- **Text with many spaces stopped the server.** Any user of a host sets the
  command line of a process, and 2,000 spaces in a row in it held the server
  for 12 seconds when the report was opened: the translation of the screen
  took cubic time, and the panel and the delivery of every agent waited. It
  now takes linear time, with the same result. The other expressions that
  read text of the host were measured, on the server and on the agent, and
  six more were corrected.
- **Command after an empty `ExecStart=` not checked.** In a systemd unit, an
  empty `ExecStart=` clears the list and the next line has the command. The
  agent read the two lines as one, and a program in `/tmp` started that way
  gave no finding.
- **Line break at the end of an identifier.** The address that opens a report
  accepted it, and the security headers of that redirect went into the body.
  Every validation of an input now goes up to the end of the text.
- **What came after a silent limit was not analyzed.** The persistence
  collectors read the first 8 KB of each file: a sudoers rule, a unit or a
  cron line after 8 KB of comments gave no finding, and the collector ended
  as complete. They now analyze the whole file, up to 2 MB, and the evidence
  keeps the short excerpt plus the line of the finding. The same was true of
  the last accounts of a large `/etc/passwd`, of keys after 1 MB, of
  immutable files after the first 50 thousand, of `LD_PRELOAD` after 64 KB of
  environment, and of the limits of the YARA, renamed utility, packet socket,
  reverse shell, open connection and growing memory checks. The limits are
  now far above a common host, what belongs to root is read first, and a
  limit that still cuts is in the outcome of the collector.
- **Memory of the setuid scan.** A common user with millions of hard links
  to a setuid file of their own could fill the memory of the agent, and the
  service was stopped by its limit. The scan now keeps at most 5,000 files,
  with those of root first, and counts the rest; the folders waiting to be
  read also have a limit, and are read in turns, one owner at a time. The
  search for immutable files has the same limit of folders, and stops at its
  time limit also in a tree with folders only.
- **Connections with an incomplete body.** With no password and no token,
  about a thousand connections that announced a body and did not send it
  took every file descriptor of the server, and no agent could deliver.
  The body now has a deadline (10 seconds for a form, 30 for a capture,
  plus the time its bytes take at 1 KiB/s), one byte at a time no longer
  extends the deadline of the headers, and each port has a limit of
  connections, in total and from the same address
  (`network.max_connections`, `network.max_connections_per_address`).
  The systemd unit asks for 8192 descriptors. With more than 64 agents
  behind one address, raise the second limit before updating.
- **Limit of login attempts per address.** Every attempt cost one
  password computation, with any user name. Above
  `network.auth.max_attempts_per_address` (20 per minute) the server
  answers 429 without it, with one line in the access record.
- **Login lock of the whole account.** Five wrong passwords locked the
  account for every address, so whoever knew a user name could keep that
  person out. The lock is now of the account for the address the wrong
  passwords came from. When many addresses try the same name, every
  answer of that name waits, 5 seconds at most, and nobody is kept out.
- **Shared token in the name of a host with a certificate.** With
  `agent_auth_mode: hibrido`, the token still spoke for a host already
  migrated to a certificate. It is now refused for that host. A host that
  lost its certificate needs the old one revoked, or an enrollment token
  bound to its uuid; the agent log says so and the captures stay queued.
- **Live process given as ended.** The exit probe fires at the end of every
  thread, and a process whose secondary thread ended was marked as ended.
  Only the end of its last thread counts now, in both engines, with the exit
  code of the process also when the main thread ends first.
- **DNS query to an IPv6 server.** It was not recorded: the kernel sends it
  through another function. Both engines now observe it.
- **Custody message of a capture that does not decrypt.** It named only a
  package corrupted or tampered with; it now also names the public key of the
  agent different from the one of the server.
- **Delivery with fields of the wrong type.** A `host` that was a list
  left the capture stored without custody check, alerts and events. The
  whole envelope is checked before the capture is stored; a field of
  the wrong type is left out and the custody screen says so.
- **Mounts by the newer calls of the kernel.** A file system mounted with
  fsopen and move_mount, or bound with open_tree, produced no event; the
  mount command of util-linux 2.40 and newer uses only these. The probes now
  see move_mount, mount_setattr and the request to mount again of fsconfig.
- **Other calls with the effect of one already observed.** The date of a file
  changed with utime, utimes or futimesat, memory made executable with
  pkey_mprotect, and a process created in a new namespace with clone or
  clone3 were not recorded. The last one has a signal of its own, Low: the
  caller stays where it was, and systemd, podman and browsers do it routinely.
- **File emptied when it is opened.** "> file" and cp empty a file through
  O_TRUNC, and the event said only that it was opened. A file with content
  emptied this way is now recorded, with the size it had.
- **Name of a DNS query sent in pieces.** A query sent from more than one
  buffer was read past the end of the first one, and the report could show a
  name that was never sent. Each buffer is now read only up to its own size,
  and a query that could not be read is counted by user.
- **Second comparison of the probe engines in one process.** The channels of a
  released BCC engine were erased later, by descriptor numbers that already
  belonged to the next engine, which stopped receiving events without a loss
  counted. They are now closed when the engine is released.
- **Target of ptrace from inside a container.** The process read or changed
  by ptrace, process_vm_readv or process_vm_writev was shown with the number
  of the PID namespace of the caller, which in the host is another process.
  The report now shows the number in the host, and the one the caller used.
- **Type of namespace in the record outside the capture window.** The record
  of clone, unshare and setns said "namespace changed or created" for all of
  them. It now says which one happened and the types of namespace.
- **unshare without a namespace.** A program that called unshare only for what
  its threads share (CLONE_FS, CLONE_FILES) was said to have changed namespace,
  High. It no longer is.
- **Target of a mount made again by its descriptor.** With util-linux 2.40 and
  newer, "mount -o remount" passes no path to mount_setattr, and the report
  said that the target could not be read. It now says that the call gave none,
  or that it could not be read: the probe cannot tell one from the other.
- **Settings of a systemd drop-in that change what runs.** A recent drop-in
  with BindPaths, RootImage, PassEnvironment, OnSuccess or Wants, among
  others, gave no finding, nor did a unit linked to a file outside the unit
  folders of the packages, such as /usr/libexec. Now only a closed list of
  settings that run nothing, and links to those folders, are left out.
- **Command hidden by a null character.** systemd and udev end a line at a
  null, and the shell skips it, so a unit, a rule or a startup file could
  run a program that the report did not show. The files are now read as each
  one reads them, and a null in a unit, a startup file, a scheduled task, a
  sudo or PAM rule or a list of SSH keys is a High finding by itself.
- **Line ends that only the report saw.** A carriage return, a form feed and
  other separators end no line for cron, the shell and glibc, but ended one
  here: a command after one of them looked like a comment, and an account
  with UID 0 and such a character in its description was in no list. An
  account line with missing fields, which glibc accepts, was left out too.
- **Rare events of root.** A loop of root, even of a call the kernel
  refuses, filled the channel kept for the rare events, and the load of a
  module could be lost. Each type now has 100 per second there; the others
  go to the common channel, up to 2,000 per second, and what is above that
  is counted. The limit follows the privilege, not the UID, so changing the
  UID does not escape it. A module the kernel accepted and a change to root
  without previous privilege have no limit.
- **Several DNS queries in one send.** With `UDP_SEGMENT` one call sends
  many datagrams, and only the first name was recorded. The names that fit
  in the copy are now read, and the other queries are counted by user.
- **Files opened through io_uring.** No system call opens them, and neither
  engine recorded the name. Both do now, in the 81st probe.
- **Tasks of anacron.** `/etc/anacrontab` runs as root and was only compared
  with the reference host. A command, a `PATH` or a `SHELL` in a folder any
  user can write to is now a finding, with the lines read as anacron reads
  them. In every scheduled task, `PATH=/tmp:/usr/bin`, with no slash after
  the folder, is now recognized too.
- **Process with any bytes in its name.** A process chooses its own name, and
  one that was not valid UTF-8 was left out of the tree with nothing said; so
  was a name the kernel cut in the middle of an accented letter. The bytes
  are now shown (`\xff`), and a process that could not be read is counted in
  the report. Present since the first versions.
- **32-bit programs outside the probes.** A program of 32 bits, or one of 64
  bits that uses `int $0x80`, enters the kernel through other functions, and
  neither engine saw it: it created a file in memory, set the setuid bit,
  emptied a log or ran another program with no event. Both engines now
  attach to those entries and read the 32-bit arguments. Programs of the x32
  ABI and the 32-bit entries of kernels before 4.17 stay out.
- **BCC engine on Enterprise Linux 9.** The fallback engine did not compile on
  the 5.14 kernel of Rocky Linux 9.9, which has a member renamed in 6.4. The
  loader now looks at the types of the running kernel instead of the version.
- **BCC engine on SLES 16.1.** The headers of its kernel use a structure that
  the BCC of the distribution does not know, and no BCC program compiled. The
  loader now provides it when it is missing.
- **Revocation left a certificate accepted.** Right after a renewal, revoking
  the current certificate of an agent left the previous one valid for up to
  24 hours. Revocation now reaches every certificate of the agent still
  within validity, and the screen says how many.
- **Limit of the shared token, documented.** Whoever has the token of
  one host can deliver and take commands under the name of another. The
  manuals say it and recommend mTLS when hosts do not trust each other.
- **Silent connections.** One TCP connection that sent nothing stopped the
  panel and the delivery of every agent, with no password and no token. The
  TLS handshake now runs in the thread of each connection, limited to 10
  seconds; the request line and the headers have 60 seconds.

### Fixed

- **Delivery that stopped on a host with many captures.** The server
  looked for the digest of a capture by reading every capture of the
  host, with its content. With 14 thousand captures (database of 22 GB)
  each search took 20 seconds: the agent gave up in 15, tried again and
  never delivered. The search now uses an index, made after the server
  starts, and a confirmation that takes more than 5 seconds no longer
  holds the contact of the agent. The first start after the upgrade makes
  the indexes: about 10 seconds for each GB of a SQLite database, in
  which deliveries wait on the agents and the login to the panel may fail.
- **Slow storage on a server with a long history.** To check the link of a
  capture with the one before it, the server read every capture of the
  host: 30 seconds for each one with 14 thousand captures, and the queue
  grew. It now reads only the last ones.
- **Probes skipped by the kernel are told.** The kernel does not run a
  probe while another eBPF program, or a read of a map, holds the same
  CPU, and what passed there was missing without a word. The capture and
  the report now give the count of each probe, on kernel 6.7 or newer; an
  older one does not count them, and that is said. The agent read its own
  counters at every turn, which could cause it, and now reads them four
  times a second.
- **A capture that stopped the report of its host.** A process whose key
  is not a PID, or a capture without its date, left the report and the
  detail of the host without a page. Such a key leaves the capture and
  is said in the report, and a part that is missing no longer stops it.
- **Error 500 for a number written with other digits.** The addresses
  and forms of the server now accept only the digits 0 to 9, up to what
  the database holds, and answer that the number is not valid. The code
  of the second factor and the interval asked by a destination too.
- **Executions not known, in the `captura` mode.** The report now also
  says there how many executions have no arguments, or no answer.
- **Text of a package without a limit.** It has the limit of the other
  texts, and columns beyond the header leave.
- **A change to root hidden, or charged to who did nothing.** A process
  that became root with no known way to it, and also held a high
  capability, came out as Low or Info, without the finding of the
  escalation: the two are now separate facts. A setuid program from
  outside the system that was running before the agent, dropped root and
  took it again, now counts. `sg` and `newgrp` change only the group and
  no longer explain a root process under them. The official setuid
  programs in folders inside `/usr/lib`, `/usr/lib64` and `/usr/libexec`
  are known, and no longer give a false High. A service born root that
  changes to its user and back is not a common user that became root.
  `systemd_exemption` also applies inside the capture window.
- **Limits of the agent that one user could use up for the others.** The
  executions that wait for their arguments, the sums per process of the
  `continuo` mode and the TLS names in pieces are now limited for each
  user, with room for root, and the ids of a user namespace count for
  who created it. What is left out is counted and said in the report.
- **A capture without a limit of size.** One process opening many files,
  making many connections or starting many programs took the capture from
  0.5 MB to 48 MB and the agent to its memory limit, where the capture did
  not end. Each user now has a limit, with room of its own for root and
  for what matters to a detection, and the report says how much was left
  out. A command line is kept up to 32 KiB, with the size and the SHA-256
  of the whole text.
- **A capture above the limit of the server held the queue.** It was
  refused in every attempt, with the later ones behind it. Its content is
  dropped and the loss goes to the server, declared in the series.
- **One user of a host could stop its deliveries.** The 64 connections
  the server accepts from an address could all be held by a common user of
  that host. The server keeps places apart for connections from ports below
  1024, and the agent uses one of them when it is refused.
- **Compacting the server database could fill the disk.** The server gave
  the free space of the file back without looking at the room that the
  copy needs, up to twice the data in use, and other services of the host
  stopped writing. Without the room it now only logs how much is missing.
- **The local database of the agent never got smaller.** Its file kept
  the largest size it had, and with a short disk that dropped captures
  in every round. The free space inside the file now counts as room, and
  the file is compacted when most of it is empty.
- **Refused module calls that used up the captures of a module load.**
  The probe sees `init_module` and `kexec_load` before the kernel
  accepts them, so three refused calls of a common user took the
  escalation captures of the rule. Calls that are not of root now have a
  rule and a quota of their own, described as an attempt, and the module
  list confirms them.
- **Probe events left out without a word.** Names above 50 in a process
  (deleted files, changed dates, setuid bits), files above 50 in the
  continuous mode, processes above the limit of the sums and arguments
  of a program without their record were dropped and not said. They are
  counted and shown. The names asked to the DNS and seen in TLS were
  recorded as if of root; they now carry the user of the process, or
  none when it has already ended.
- **What one user did that hid or erased the records of others.**
  Records left out of one user no longer suspend the check of the kernel
  records for the whole host. Suggestions of capture keep one line per
  rule, with the count. Changes of watched files and vitals triggers
  seen with the server down are joined and counted, instead of leaving
  the queue. The list of known findings loses only the oldest ones. A
  program in `/tmp` called by `//tmp`, by a relative path or by a link
  starts an escalation. Only the account that owns the database of the
  server has its temporary files left out of the records.
- **Records lost when the agent stops.** What the probes saw between the
  last capture and the stop was lost. It now waits on disk, next to the
  local database, and goes in the first capture after the start, which
  also says for how long the agent was stopped.
- **Script with the name of the test scenario.** A script of a common
  user called `chaos_maker.sh` had every capture marked as a test: out
  of the usual pattern of the host and under the retention of test
  captures. Only a process of root counts as the scenario now.
- **Parent process that calls itself systemd.** An escalation to root
  whose parent only had the name `systemd` went from High to Info. The
  user systemd is now the installed program started by PID 1. A program
  whose file was deleted no longer passes for the installed one, unless
  the image in execution belongs to root.
- **Escalation behind a long chain of processes.** After 64 parents the
  chain was cut and an escalation to root was reported as Info. The
  chain is now followed to its end, and each process is read once.
- **Requests the kernel refused were reported as done.** A common user
  who tried to open `/etc/shadow` or an SSH key of the host, or to turn
  on the setuid bit of a file of root, had a High or Medium finding
  saying it was done. The permission is now checked: without it, the
  finding says it was an attempt, Medium or Low.
- **Credentials opened by a program known only by its name.** A process
  already gone was exempted by the name in its command line; now by the
  program the kernel was asked to run. `scp`, `sftp`, `rsync` and `git`
  no longer count as owners of the SSH private key. A file named as a
  credential outside the home folder of an account is Medium, and each
  process gives one finding per kind of credential, with the number of
  files.
- **Detections that one user could mislead or exhaust.** Writable and
  executable memory went from High to Low by the name `java` or `node`
  in the command line; now the installed executable decides. A control
  group named by the user no longer makes a container. A long argument
  no longer hides the script behind it. A key placed in
  `authorized_keys` while the file was above the limit is reported. A
  link from `~/.ssh` to the folder of root no longer gives its keys to
  the account. YARA rules no longer read the new file at the path of a
  deleted program, and look at each program in memory. Scripts started
  by `rpmbuild`, or by `rpm` of a common user, are no longer left out.
- **Time and space of the detections shared among users.** Each module
  reports up to 50 findings about processes of one common user, the
  gravest first, and says how many were left out. The hash of a program
  is calculated once per file, and one user no longer uses the time, the
  memory followed between captures nor the base of known programs of the
  others. The questions to the package manager about setuid files have a
  total time, with the files of root first.
- **Log messages left out are now reported.** With more than 500
  messages of journald or auditd in the interval, the report said
  nothing, and the messages of one user pushed out those of root. Now
  root keeps half of the places, the rest is shared among the users, and
  the outcome of the collector says that the limit was reached. A
  message written by another user carries its UID and program: `logger
  -t sshd` no longer looks like `sshd`.
- **Persistence read in more places and dated by the system.** Drop-ins
  (`x.service.d/*.conf`), the systemd units of each account and the
  crontabs of openSUSE and SLES are now read. A path in a comment no
  longer counts as executed. A file changed in the last 24 hours with an
  older modification date is reported, unless its package explains the
  change. A file about which the package manager did not answer is no
  longer described as belonging to no package.
- **Connection hidden by a local listener.** A program listening on
  `127.0.0.1` hid its own connection to another host made from the same
  port.
- **Process tree told apart by facts.** A PID reused in the same capture
  is another process, and the earlier one stays summarized in it. A name
  with spaces no longer shifts the CPU time, a file named "x (deleted)"
  is not a deleted program, and the owner of a file opened in a
  container is read inside the container. The search for immutable files
  gives each folder its share of the time and says when it was cut.
- **Preserved evidence keeps a part for root.** One common user can no
  longer take the whole budget of the acquisition, and the bytes read to
  compute the hashes have a budget too
  (`forensics.acquisition.read_max_bytes`, 256 MiB).
- **Long DNS and TLS names no longer vanish.** A name longer than what
  the probe copies is kept up to there and ends in "...". Arguments and
  paths cut by the probe get the same mark.
- **Hidden modules claimed only after a second reading.** A list of
  modules that cannot be read is said in the outcome instead of making
  every module look hidden. The search for hidden PIDs on a host with 4
  million PIDs dropped from 12 to 1.5 seconds.
- **Code loaded from outside the system seen by its mapping.** A library
  without `.so` in the name, a file in memory and a library anyone can
  change under `/opt` are now checked.
- **Findings grouped without losing evidence.** One finding per user and
  value of `LD_PRELOAD` instead of one per process, and two objects with
  the same title and target keep the evidence of both.
- **Forbidden service seen running only by its executable.** A program
  that called itself by the name of the service made the rule count as
  in use. A watched file whose modification date was put back is now
  noticed.
- **ATT&CK identifiers and calendar addresses.** The technique of a
  finding is only turned into a link, and only counted, when it has the
  format of the catalogue. Every address of the calendar and of the
  repeated events is escaped when it becomes HTML. A technique without
  an entry in the local catalogue is described as having the right
  format, no longer as valid.
- **Types of the data of a capture.** When a capture is opened, each
  field is checked against the type the screens expect. A value of
  another type, too long or too deep is left out and named in the
  report, instead of stopping the screen, the export or the list of
  packages. The stored capture does not change, and the custody check
  still reads it as it was delivered.
- **Alerts per host.** The same finding in two hosts is announced for
  both. The window that avoids repeated alerts is of one agent, and what
  is past it leaves the memory.
- **Limits per agent on the server.** The names and the unknown keys of
  a delivery have a size limit. An agent that delivers without asking
  fills at most its own part of the queue. Certificate renewal is
  limited to 8 per hour, and refused enrollments are recorded once per
  window. The size limit of the captures removes first those of the
  agent that takes the most, and the cleanup no longer runs inside the
  request of an agent.
- **Cuts of the timeline.** Equal events of different processes or
  targets are kept apart, an event never shows after its reception, and
  process starts have a limit per capture shared among the users. The
  connections, processes and differences left out are counted in an
  event. Compliance rules seen in execution come first in the findings,
  with the number of the others, and a UDP message that was cut says how
  many bytes were left out.
- **Cost of the screens.** The panel, the history, the custody of a host
  and the timeline no longer get slower with the number of requests and
  captures kept. An old scenario or OpenSCAP request no longer
  disappears behind newer requests of other kinds.
- **What the screens leave out.** Commands, lists and results cut to fit
  end in "..." with the whole text in the tooltip, or say how many items
  were left out. Processes whose parents form a circle and the second
  installed version of a package, such as the kernel, now show in the
  report. Texts that said more than the data proves were rewritten.
- **Key change and time stamp.** A capture signed with a replaced key is
  judged by the time the server received it, not by the date the host
  declares, and a key declared as created is only accepted when it is
  enrolled. A capture whose time stamp did not fit in the queue is
  stamped later instead of staying pending.
- **Limits per user.** The public API answers 429 above 300 requests a
  minute of the same user, two readings of the recent findings at a time
  or 20 valid tokens. Login requests from one address no longer push out
  the ones of others, a change of settings that waits stays on the
  screen, and the copy of the settings leaves out the path of webhook
  addresses.
- **What the reports leave out.** The reports, the comparison with the
  reference host, the TAXII filters and the messages to other systems
  say how many items were cut. The method of the capture is only met
  with version, case and operator, and a capture that detected nothing
  no longer declares the detection check as gauged.
- **A wrong clock offset took an event out of the timeline.** A host
  that declared an offset of many years had its events stored in 1868,
  and the next cleanup removed them. An offset that is not possible is
  refused, and the event says so; the period of the events now counts
  from their reception by the server.
- **The name of a process no longer proves that it may become root.** A
  process that called itself `sudo` became root without asking for a
  capture, and an effective UID of 0 was not looked at. The probes now
  read from the kernel whether the caller was already root and which
  setuid program it runs, compared by device, inode and generation.
- **The modules the kernel loads by itself no longer use up the captures
  of root.** A common user can provoke these loads. They have a rule of
  their own, `modulo_automatico`, and are still recorded.
- **A module without a valid signature or out of the tree asks for a
  capture of its own.** The new probe `module_load` sees every module
  the kernel accepted, before its code runs, also one that hides from
  `/proc/modules`.
- **A request to execute a program was read as an execution.** Asking
  for a file that does not exist replaced the command line of the
  process. The executed program now comes from the kernel
  (`sched_process_exec`), and a refused request is counted as an
  attempt. A burst of executions of one user leaves in doubt only its
  own requests, and the queues that join the two are not walked at each
  event when they are full.
- **Limit of open files of the agent.** The BCC engine opens one file per
  processor in each channel, and the channels went from 4 to 7: with the
  default limit of 1024, a host with about a hundred processors would lose
  channels. The systemd unit and `run-agent.sh` now ask for 65536.
- **A burst of one user hid the events of the others.** With one call
  repeated in a loop, executions, module loads and changes of
  credentials of root were lost. Each common user has a quota of events
  per second, the important events of root travel in a channel of their
  own, and what was lost or cut is stated by channel, kind and user.
  Going over the quota is a finding.
- **Executions of root have a channel of their own.** With the processors
  busy, a common user within its quotas filled the common channel, and
  executions of root lost the arguments or the end of the process.
- **Nested user namespaces count for one user.** Above 8 levels the quota
  counted for an inner ID, and one user had a new quota with each one.
- **Change to root through the saved UID or the UID of the files.** A
  change that sets only the saved UID to 0, or only the UID used for
  files (`setfsuid`), is recorded and triggers a capture as a change to
  root. A file server that is already root and changes that UID is not.
- **A change to root is never cut by a quota.** The change made without
  a setuid program has no quota, and the ones by a setuid program have a
  quota apart, whose cut asks for a capture.
- **Rare calls have a quota apart from the opening of files.** This
  covers memfd, bpf, namespaces, mounts, special files, `io_uring`,
  refused module loads and the requests to take or write in another
  process, which a loop of `ptrace` no longer hides. The dates of files
  and the files cut have another one.
- **Small cuts of rare calls could be left out of the list.** With many
  users, the list of what was cut kept only the largest counts. The most
  serious kinds now come first.
- **Simultaneous reads and writes were not all counted without fexit.**
  The CO-RE engine asked for the limit of the kernel, of 10 calls or
  twice the CPUs. It now asks for 4,096, as the BCC engine does, and the
  capture says how many returns were missed in each function.
- **One user could fill the maps of reads, writes and packets.** From
  then on root was not measured, with nothing said. The maps have three
  times the room, a part by user, and a count of what had no place. The
  sums are kept by process and start, so a PID used again does not
  receive what another process did.
- **The BCC engine gave other values than the CO-RE one.** The IP
  version of a dropped packet came as 0, and `fchmodat` had 1 in the
  place of the folder. It also did the whole work of each event before
  asking whether that kind goes out, and its channels of DNS, TLS and
  arguments were small.
- **Accepted connections with port 0.** When the client gave up before
  the server accepted the connection, the event had no port.
- **A removed or renamed file has its whole path.** The event had only
  the last folder, and a long name was cut with no mark. It now has the
  mount point and up to four folders, with "..." when there are more. The
  root of the host can be a btrfs snapshot.
- **The TLS name of a ClientHello sent in pieces was lost.** The name is
  now read when the program sends it in several writes or buffers, or
  after a large key.
- **A long chain of processes stopped the capture.** About a thousand
  processes, each one child of the other, ended the sum of the tree and
  the drawing of the report with an error.
- **One rule could use every capture of an escalation chain.** Three
  escalations by programs run from `/tmp` left the load of a kernel module
  without a capture for up to an hour. `daemon.escalation.max_chain` is now
  the limit of each rule; the whole chain has twice as many, and the first
  capture of each rule is always kept. **For who already set it:** with the
  same value there may be more captures in a chain (up to 6 instead of 3
  with the default, plus the first one of a rule that had none); to stay
  near the previous total, use half of the value. Rules that wait together
  are answered by one capture, which names them all.
- **Records between captures pushed out by one user.** The agent kept the
  first 5,000 and only counted the others: programs run from `/tmp` in a
  loop hid a kernel module loaded afterwards. Now 1,000 places are
  guaranteed to root and 1,000 to the records without a trigger of the
  other users, in equal parts; when the room is full, the record that
  leaves is of the user that holds the most above its own guarantee. The
  report says how many were left out, by rule and by UID. The server used
  only the first 2,000 in the timeline, without saying so; it now takes
  5,000, with the same guarantees, and the timeline says how many were left
  out. For the host log lines, the most urgent ones stay. The finding of a late module load
  gives the instant of each load the probe saw.
- **One log line per trigger after the escalation ceiling.** Any user could
  fill the agent log by running a program from `/tmp` in a loop. The log
  now has one line when the ceiling is reached and one with the count per
  rule when the chain ends; the same applies to the test scenario. With the
  escalation off, or only suggesting, the log no longer says that the
  ceiling was reached.
- **The whole executable was read again for each process.** The MD5 of a
  large program run by many processes delayed the capture and could make the
  agent lose events. A file is now read once while it does not change, with
  a limit per file, and per user and range of size in each capture. When the
  MD5 is not calculated, the report gives the reason and the size of the
  file. The program of a container gets its MD5 too, and an executable on a
  remote mount that does not answer no longer holds the capture, nor does
  one that answers slowly: the wait for remote mounts has a limit per user
  in each capture.
- **Kernel modules said to be loaded after the boot.** The date of the folder
  in `/sys/module` was taken as the load time. The kernel dates the folder
  again when it drops its cache, and `root` can set any date: a host got one
  finding per module with nothing loaded. The finding now needs two captures
  of the same boot, one without the module and the next with it. When the
  probe saw a load in the interval, the finding gives the program: probable
  with one new module, a list of candidates with several.
- **Kernel module outside any package.** It was checked only for a module with
  a late date. Every loaded module is checked now, with a finding of its own,
  against the file it was loaded from, also when that file is no longer there
  or is not the one in memory. Many modules in the same situation make one
  finding, with the count and the probable cause of each: package of the
  running kernel removed, package updated, or a kernel built on the host.
- **Package manager asked once per setuid file.** 500 setuid files left in
  `/tmp` by a common user added 11 to 32 seconds to every capture. The files
  are now asked 50 at a time, with the same answer each one gets alone, also
  for names with spaces or line breaks and for paths moved by the merge of
  `/usr`. One that gets no clear answer is asked alone. On Debian and Ubuntu,
  a file named `*` no longer gets the package of its neighbours.
- **Live process shown as gone and new.** The start of a process came from
  the date of its folder in `/proc`, which the kernel sets again when it
  drops its cache: the comparison then showed the same process as one that
  vanished and another that appeared, and the timeline repeated it with
  another date. A process is now the PID, the start the kernel recorded and
  the boot. The timeline uses that start; without it, the event says that
  the start is not known. Against a capture made before this version, the
  PID and the program decide, and the screen says so. After the upgrade, a
  process already in the timeline shows once more, with the right date.
- **Folder without permission.** One cron folder that could not be listed
  stopped the whole collection of scheduled tasks. The collector now goes on
  with the others. The collectors of systemd units, udev, PAM, sudo, startup
  scripts, kernel modules and user folders, and the setuid scan, skipped such
  a folder and said they were complete: the capture now says `incompleto` and
  names it, and the comparison with a reference machine does not take what was
  in it as removed.
- **Finding given as gone when it was not checked.** When the collector of a
  finding failed, or did not read every folder, the timeline and the
  comparison of captures said the finding was gone, and the next capture
  showed it as new. Both screens now say it could not be checked, with the
  reason, and a finding that is still there is not new after that. When only
  some folders could not be read, this holds only for the findings inside
  them. Each finding in the capture now names its collector.
- **Setuid scan that stops at the time limit.** The outcome said it had
  finished, and the partial result took the place of the previous one: a
  file found the day before left the report while still on the host. A file
  the scan did not reach now stays while it exists with the bit, with the
  date of the scan that last saw it, and the outcome says incomplete, with
  the reason, until a scan ends. The limits of 500 files kept and 50
  findings are also in the outcome, and the files with the powers of root
  are the ones kept: before, a common user with many files could leave
  them out.
- **Hidden processes reported as checked.** When the listing of `/proc`
  failed, the search for hidden processes looked at nothing and ended as
  complete. It is now a failed collector, with the reason.
- **Comparison with the reference stopped by a malformed capture.** A part
  of the capture in a format that is not the expected one, such as a number
  in place of a list, is now not collected, instead of an error.
- **Reverse shell inside a container.** The check looked for the connection
  only in the network of the host, and a shell connected from the network of
  a container gave no finding. It now reads the network of each process.
- **Tasks of `at` in the comparison with the reference.** The folders
  `/var/spool/atjobs` and `/var/spool/cron/atjobs` were not compared, nor
  the eleventh listening port of a program. A reference taken by an older
  agent, which did not read them, gives no new task or port.
- **False warning of a wrong type.** Opening a report wrote in the log of the
  server that a process had fields of the wrong type when the agent had only
  not been able to read its namespaces.
- **Timeline of all hosts slow with many events.** The calendar read
  every event of the month: 66 seconds with 8.8 million of them. The
  server now keeps a count by host and 15 minutes, written with the
  events. On the first start after the upgrade it counts the events
  already stored, in the background; until it ends, the screen reads the
  events as before.
- **List of events of one day slow with many events.** The total in the
  title counted every stored event on each opening: 21 s with 8.7 million
  events. It now comes from the summary the calendar already keeps.
- **Texts of screens with data.** The compliance of a host, the hours of a
  day in the timeline, the custody and coverage screens showed Portuguese
  on the English screen and words without accents on the Portuguese one.
- **Immutable file missed in a large /tmp.** The agent ran lsattr once per
  file, and with 10 thousand files the 2.5 seconds of the scan ended
  before the newest folder: the finding T1222.002 did not show. It now
  asks the kernel (statx) and runs lsattr only on the marked file.
- **Immutable file marked during the capture.** The list was reused for
  30 seconds, even from the previous capture. The folders are now read
  at the start and at the end of each one.
- **Process born at the start of a capture.** A process created between
  the read of /proc and the opening of the probes, and idle after that,
  was missing from the capture. A second, short read now runs with the
  probes already open.
- **Package manager that does not answer.** A query without an answer was
  read as "belongs to no package": on Ubuntu, `ssh-keysign` was reported
  as a setuid file outside any package for a whole day. The query is now
  repeated, also in the next capture, and a finding without an answer
  says so.
- **Test scenario without a container engine.** The simulated container
  stayed after the cleanup and delayed the stop of the agent by 90
  seconds. The firewall step now uses nftables on hosts without iptables.
- **Scenario check in Portuguese on the English screen.** The description
  of each artifact was not translated. The title of the check, the modules
  that did not run, the warning to copy the memory, the kind of credential
  in the title of a finding and the reason of a collector that did not run
  had the same problem, and lacked accents on the Portuguese screen.
- **Timeline of one day wider than the window.** The hours are now in two
  rows of 12, the calendar tabs mark the one in use, and the notice of the
  most recent events names the strip of hours instead of its position.
- **Replacing a vulnerability or control base.** The file, its index and
  the manifest were written one after the other: a stop in the middle
  left the new base described by the old manifest, and the daily update
  and an import at the same time could lose an entry. A replacement that
  stops is now finished by the next reading, and only one process writes
  at a time.
- **Day of the captures calendar too heavy.** With 16 thousand captures
  on one day the page had 14 MB, almost all in rows inside closed groups.
  The whole day opens 20 captures of each group; the chosen hour lists
  all of them.
- **Test scenarios one after the other.** When a second scenario started
  before the end of the first, the cleanup gave back to
  `/etc/ld.so.preload` a line of the scenario itself, already without the
  library, and every program of the host printed an error. Each scenario
  now takes out only its own line.
- **Data of the host translated on the screen.** An account called
  "administrador" showed as "administrator" in the English report, and a
  host called "seguranca" gained an accent in the Portuguese one. What
  the host wrote (program, account, path, unit, container, package, host
  name, label, reason) now shows as it came, in the two languages. The
  report after the first one also takes about one fifth of the time.
- **Access record in Portuguese on the English screen.** Thirty actions
  and reasons, such as "usuario desativado", had no translation.
- **Menu on the packages and standards pages.** The two pages of a capture
  had no menu, and on the executive page the menu was cut at the reading
  width. The three now have the menu of the other screens, which stays out
  of the print.
- **Server without storing anything while it compacted a large database.**
  Every 500 removals the server wrote the whole SQLite database again, even
  with almost nothing to give back. With 14 GB that took seven minutes, and
  the heartbeats that arrived in that time were lost. It now does so only
  when at least half of the file is free.
- **Writes of the server waiting for the cleanup of old events.** Every 500
  heartbeats the cleanup read all the events with the database locked: with
  18.5 million, 13 to 17 seconds, or more on a busy disk, even with nothing
  to remove. Heartbeats that arrived in that time could be lost. It now
  reads only the events past their age.
- **Retention, Scenarios and Captures screens slow with many captures.**
  With 65 thousand captures they took from 5 to 10 seconds, because the
  database walked over the content of each one. Indexes with what these
  screens show are made in the background on the first start after the
  upgrade.
- **Reads lost with many threads at once.** The return probes follow a
  limited number of simultaneous calls: with 64 threads reading, 679 of
  4,352 reads were counted. The same happened with the accepted
  connections of a server with many threads. All of them count now.
- **Disk time zero for databases.** Programs that read with preadv, AIO
  or io_uring showed no reads and no disk time.
- **First capture of a collection plan.** A plan made for "now" always
  ended with one capture missing.
- **Escalation started by ordinary programs.** The setuid programs of the
  distribution (exim4, mount), runuser and the services systemd starts
  were taken as a process that became root without sudo.
- **Event channel of BCC on small hosts.** With 2 CPUs, 64 connections
  accepted at once filled it. It is larger on hosts with up to 16 CPUs.
- **SSH key reported without a new key.** An account created over a home
  folder that already existed was reported as a key added. The keys are
  now compared by file.
- **Connections already open in the correlation.** The rule for a program
  in a writable folder that keeps an outgoing connection and comes back
  did not see a connection made before the capture.
- **Bug report template.** It offered the run modes snapshot and live,
  removed in 2.0.0. It now asks where the problem happens, the probe
  engine and the outcome of each collector, and warns not to paste
  capture content in a public issue.
- The Portuguese screens and reports show the accents in every sentence
  of the product. Many explanations, badge descriptions and notices
  still came without them. Data collected from the hosts is not changed.
- **Refused credential seen as a network failure.** The server closed
  the connection with the body of the request still to read, and the
  agent could lose the 401 answer. The rest of the body is now thrown
  away first, up to 64 MB and 10 seconds.
- **Captures shown in the comparison form.** With a capture older than
  the 100 most recent, the lists showed another number.
- **Vulnerabilities tab in English.** Filters, column titles, use in the
  capture, sources and the label of the capture time no longer stay in
  Portuguese.
- **Red Hat archive read with an error.** Any exception ends the zstd
  program, a malformed CVSS score counts as no score, and the open
  archive has a ceiling of 100 GiB and 1,000,000 files.
- **A container could pass for the agent by its command line.** The
  privileged container finding dropped the ATT&CK technique and the
  referral when "sys-inspector" appeared in the arguments of any process
  of the container. The agent's own container is now recognized by the
  container id the agent reads for itself.
- **Setuid scan skipped neighbor folders.** A folder that only shared the
  start of the name with a container folder, such as
  `/var/lib/docker-tmp`, was left out of the scan.
- **Opening a capture by date read the whole history of the host.** The
  date search, the comparison, the process detail and the reference
  machine now read only the captures they need, by the index.
- **Reference comparison failed with an empty program path.** A listening
  process whose path had no name now shows as "?".
- **Slow delivery with many agents.** The server shared 10 fixed slots
  among the agents waiting to deliver, one or two each. The share now
  follows the room left in the ingestion queue, and a full queue asks
  for 15 to 30 seconds, not 60.
- **A new PostgreSQL connection per operation.** The server opened about
  18 connections for each capture stored. Idle connections, up to 8, are
  now used again.
- **Timeline events stored one by one.** A capture brings from 50 to 170
  events, and each one was a command of its own. They are now stored 50
  per command, and with 500 hosts in continuous mode no capture is left
  waiting, on SQLite or PostgreSQL. Measured capacity in section 6.4 of
  the infrastructure guide.
- **Fixed version of another package in a vulnerability.** The versions
  cited in an OVAL branch that was false were listed as if they were of
  the finding. Only the true branch counts now.
- **Ingestion stopped 3 seconds after every batch.** The server stored
  one batch and waited, whatever the queue held: at most 151 to 175
  captures a minute in the lab, and above that the queue only grew. It
  now stores batches in a row while the queue has captures, up to 500
  per round, and waits only when the queue is empty.
- **Comparison limited to the 100 most recent captures.** Older
  captures could only be compared by typing the address. The comparison
  now also takes two dates and times, and the captures list of a host
  takes a day and lists all of that day.
- **Timeline cut at the most recent events.** With an hour chosen, the
  list kept only the 1,500 most recent events, so the start of a busy
  hour (12,802 events in one lab hour) never showed. The chosen hour is
  now read whole, up to 20,000 events, with a band of 10-minute buttons
  and their counts to narrow it; the reading of the sequence says which
  slice it analyzed, and the warning, when it still applies, says from
  which instant the list starts.
- **Compliance tab and remote components.** The note about the remote
  components of the SCAP content did not say that the server crosses the
  package fixes they check on the Vulnerabilities tab; it says so now.
- **Site top bar at 320 pixels.** The GitHub button reached the right
  edge and went past it when the browser kept a scrollbar.
- **Operator manual and the scenario.** Section 5.1 says why each
  scenario module triggers an EDR or antivirus and asks to agree on the
  run with the security team. The quick table credited
  `/etc/ld.so.preload` to `--rootkit`; it comes from `--lote2`.
- **Restore mixed with the previous database.** With the server ended without
  closing the database, its `-wal` file stayed beside the restored one and
  SQLite applied it: the result was the newer captures back or a corrupted
  database. The `-wal`, `-shm` and `-journal` files are now kept together
  with the previous database, a database in use is refused, and the number of
  captures is compared with that of the copy.
- **Alert of a stored capture as not stored.** A capture whose step after the
  write used all its attempts was announced as "not stored by the server".
  The alert, the Health screen and the metric now tell the two cases apart
  and name the missing step.
- **Agent out after a lost renewal answer.** The server counted the previous
  certificate as replaced before the agent had the new one, and the agent was
  refused 24 hours later. The replacement now counts from the first use of
  the new certificate, the agent replaces key and certificate together, and
  a refused renewal has its own message in the log.
- **Agent CA replaced when one of its files was missing.** The server created
  another CA, which invalidated the certificate of every agent. It now does
  not start and says which file is missing.
- **Cold archive.** The database changed before the archive was safe on the
  disk, and all the captures were in memory at once (244 MB for 120 MB). The
  file and its folder are now written to the disk first, and one capture at a
  time is in memory.
- **Capture lost when the server could not store it.** Also in 2.0.3 and
  older. A write that failed once (disk full, database locked) left the
  entry as failed for ever, the resend of the agent was answered as a
  duplicate, and the agent erased its copy by the count limit. The server
  now tries again, with a wait of 30 seconds to 1 hour, for about one
  day; the resend puts the entry back in the queue; the agent keeps a
  delivered capture until the server confirms it was stored. When the
  attempts end, the Health screen shows it and an alert goes out, and a
  restart of the server tries again. The failed entries that an older
  version left are tried in the first start of this one: before updating,
  look at the failed count of the Queue screen and correct the cause.
- **Alerts lost by a failure after the write.** An error or a stop of the
  server between the custody check and the alerts ended with the entry
  as done, without alerts, exports or timeline events. Each step is now
  recorded, and only the missing one is repeated.
- **Import of a base blocked by an incomplete record.** A replacement
  record without one of its fields stopped every later import of the
  vulnerability or control bases. It is now discarded with a line in the
  log.
- **Captures lost before delivery.** The count ceiling of the agent
  (`storage.max_snapshots`) erased captures that the server had not received
  yet, with no log line, and the server showed a broken chain of custody. Only
  delivered captures lose their content now. The undelivered ones have their
  own disk limit (`storage.max_pending_mb`, `storage.min_free_mb`); past it, the
  signed custody record goes to the server as a declared loss, shown apart from
  a break. Captures erased by an earlier version are declared after the upgrade.
- **SSH logins and `sudo` as findings.** Each SSH login on a host with
  OpenSSH 10 produced two High findings, and `sudo` and `runuser` produced one
  while running. An installed program that belongs to a package is no longer accused; a copy with
  the same name in another folder still is.
- **Portuguese on the English screens.** With data in the database, the
  timeline list, the calendar, the queue, the command log, the comparison,
  the custody, the packages, the compliance requirements, the account and
  user screens, the access log, the scenario banner and parts of the agent
  report showed Portuguese text in English. The sentences built from pieces
  are translated whole at the source. In the agent report, the findings
  the agent writes in Portuguese (rootkit, memory, hidden processes,
  correlation), the local ATT&CK descriptions, the confidence badge, the
  evidence help and the probe engine reason now show in English. The
  sources table, the collection result in the command log and the "last
  hour" link, which kept the browser default blue on the dark background,
  were fixed too. Literal quotes of Brazilian law stay in Portuguese.
- **English on the Portuguese report.** The names of the probe signals, of
  the icons and of the process fields, and the reasons of a marked process
  showed in English. The letters of the severity strips now follow the
  language: C, H, M and L in English; C, A, M and B in Portuguese.
- **Titles in the language of the screen.** The titles of the findings
  and of the timeline events, stored in English or Portuguese by the
  rule that made them, are translated for display. The stored text, the
  digests and the exports do not change.
- **Title of the report.** The host title is right below the menu, in the
  host report and in the executive report.
- **Test scenario screen.** `chaos_maker.sh` shows only the module lines,
  warnings, errors and a final summary of what ran and what the cleanup
  undid; `--verbose` shows every step, as before. The help listed only part
  of the options. The agent keeps running it with `--verbose`.
- **Alert destination that does not answer.** A webhook or Telegram that
  accepted the connection and never answered held the storage of every
  capture for 10 seconds per alert. The alerts leave from a queue of their own,
  like the SIEM output; past 200 waiting, the newest is discarded and logged.
- **Slow server delaying the captures.** Delivery and capture shared one loop,
  so a server that accepted the connection and did not answer doubled the
  capture cycle. The conversation with the server now runs in a thread of its
  own, a backlog leaves at once when the server recovers, and the Health screen
  shows the delivery delay and the losses of each host.
- **Commands that only cite `/tmp`.** `mktemp -d /tmp/x`, `rm -rf /tmp/x` and
  `vim /tmp/notes.txt` showed as Critical, "Executed from unsafe path". Only
  the program that runs counts now, alone or handed to an interpreter, and one
  fact adds one signal: running from a temporary folder is High.
- **Agent signing key trusted on the first capture.** `init-agent` now creates
  the key and enrolls the public one on the server before any capture, with
  proof of possession, and shows the fingerprint to compare with
  `--list-agent-keys`. A key already enrolled is never replaced: the new one
  stays pending of approval.
- **False alarms on clean hosts.** Seen on Debian, Ubuntu, Fedora and AlmaLinux:
  the empty `.placeholder` files of `/etc/cron.*`, the library cache replaced
  by an update, `systemd-userwork` reading the shadow file and the files that
  `netplan` writes again at each boot are no longer findings. A packaged Perl
  script that reads the shadow file, such as `debconf`, is reported as Low. The
  job counter of `at` (`.SEQ`) is no longer a finding on openSUSE and SLES.
- **Jobs of `at` missed outside openSUSE and SLES.** The queues of Fedora,
  Oracle, Amazon, Debian and Ubuntu are read too. Only the commands of the job
  count and are kept, not the environment of who scheduled it.
- **Renamed system utility missed.** Only the first eight programs of the same
  size were compared; Debian has twenty of them.
- **Same capture stored twice.** A server stopped right after writing a capture
  stored it again at the next start, and the copy broke the chain. The capture
  already stored is recognized and only the pending work is completed, on the
  stored content. A capture that arrives after being declared lost fills the
  same record, and the former loss stays in its custody check.
- **System services with capabilities.** `rtkit-daemon` and similar services
  showed as High in every capture. A packaged program started by its own
  packaged unit, without local changes, is now informational and names the unit.
- **Library loaded from `/dev/shm`.** The library list of the process skipped
  everything under `/dev`; code mapped from `/dev/shm` now appears and is
  marked as suspicious. Shared memory used as data stays out.
- **Report size.** The disk data of each open file and the long hints of the
  process detail are stored once per report and written when the detail opens
  or before printing. A report of 175 processes went from 3.3 MB to 2.5 MB.
- **Noise of the tool itself between captures.** The agent ignored only the
  programs it started directly; now also the ones these start, such as the
  verify script run by `rpm -V`. With server and agent on the same machine, the
  temporary files of the server SQLite database are counted, not listed.
- **BCC probes near the stack limit.** The event moved from the 512-byte stack
  of the probe to a per-CPU area, as the CO-RE engine already did.
- **Files under `/etc` in the Python package.** `pip` placed them inside
  `site-packages/etc`, where nothing reads them. The Python package no longer
  carries them, the RPM and DEB packages take them from the sources, and the
  guide says that an installation by `pip` needs `--config`.
- **Uid change signal and sudo badge.** Their explanation cited an internal
  rule code and a constant of the code; they now say what the signal means.
- **Kernel module description in English.** The description of each module
  that marks the kernel showed in Portuguese on the English screen.
- **Performance findings.** They no longer carry the warning about deleting a
  file, which belongs to file findings.
- **Reads in progress when another tool loads eBPF.** Documented: attaching or
  detaching an `fexit` swaps the kernel trampoline, and the reads asleep at
  that instant leave the latency sum. The test suite loads one engine at a
  time across its parallel groups.
- **Escalation exemption of systemd children.** A process named like a
  systemd child counts as one only while it still runs the program of PID 1.
- **Wait for an inspector.** The inspector waiting for its next event no
  longer counts as a process held by itself.
- **Program that starts as root and gives root up.** Its capabilities, read
  while it was still root, were charged to the user it became, as a High
  finding (`chronyc reload sources` on Fedora 45). A process that keeps
  high-impact capabilities after leaving root is still a finding.
- **User of a process that changes it.** Events of one process arrive out of
  order, and one made before the change put the old user back: a program
  that had left root could end the capture as root. The user now follows
  the time of the kernel, and the change event itself.
- **Service that becomes root.** A process of a service that reached root and
  stayed root had no finding, because the rules looked at common users and at
  login sessions. The kernel record of the change now decides: a change to
  root by a program that is not one of the setuid programs of the system is
  a High finding, even when the process ends or runs another program later.
- **`pkexec` waiting for an answer.** Its power of root was reported as a
  common user with high-impact capabilities. The setuid programs of a
  package no longer are, as `sudo` and `su` already were not.
- **Mail sent on Debian and Ubuntu.** `exim4`, a setuid program of the system,
  was reported with the user it had left, and so was the child `sudo` makes to
  ask for the password when it ended before its program was read.
- **Short `sudo` commands and `pkexec`.** A `sudo` that ended before the
  agent read its program left its command as a root process with no mediator.
  The setuid program is now known by what the kernel saw at the change of
  user. The command `pkexec` runs in its own process is explained by it too.
- **Return probes that cannot attach.** When the `fexit` of one function is
  refused, only that function goes back to its `kprobe`.
- **Copy from SQLite to PostgreSQL.** The tool left the collection plans, the
  export queue and the TAXII collection behind, with a warning. It takes them
  now, and the numbering goes on from the largest id ever used, so that a
  destination does not skip the first events after the move. The copy of a
  server with changes made on the Settings screen no longer stops halfway.
- **Containers of Kubernetes.** The id shown was a part of the pod uid, equal
  for all the containers of the pod; it is now the id of the container.
- **Configuration reference.** It has the keys that were missing, among them
  the `notify` section of the alerts. `security.crypto_backend` and the
  `features` section, which had no effect, left the documents and the example
  file. The example of the YARA rules shows `enabled`, without which they do
  not run.
- **Operator manual.** Address of the screens of a host that were missing; the
  access record is at `/admin/acessos`, not at `/log`.

## [2.0.3] - 2026-12-18

This version fixes the option checks of the container entrypoints and the
writing of the agents entry bundle, and corrects the diagrams and the
manuals found by the audit of 2.0.2.

### Changed

- **Diagrams.** The English topology diagrams of the three deployment
  scenarios (lab and small scale, corporate multi-distro and air-gapped)
  and one label of the probe activity diagram carried Portuguese text;
  they are now in English. The lab diagram no
  longer shows the removed scenarios package: `chaos_maker.sh` ships in
  the agent package.
- **Manuals.** Version references moved to 2.0.3. The Portuguese manuals
  call the place of tests "laboratório". The server container README
  says that the configuration file of the container is `config.yaml`,
  named `config-server.yaml` in the package install.

### Fixed

- **Server container entrypoint.** `--bundle-out`, `--server-name`,
  `--server-port` and `--ca` given without a value ended the script with a
  shell error; they now stop with exit code 2 and the usage.
  `--server-port` accepts only a number from 1 to 65535.
- **Agent container entrypoint.** The usage said that the container runs
  privileged; it now lists the capabilities that `run-agent.sh` applies.
- **Agents entry bundle.** Writing the bundle into a folder that does not
  exist failed; the folder is created (mode 0700). An error while writing
  the bundle no longer leaves a partial `.si-bundle-*` file beside the
  destination, and the previous bundle stays.

## [2.0.2] - 2026-12-17

This version fixes the enrollment of agents with the server and agent
containers, publishes the container images and the release files that the
documentation of 2.0.0 and 2.0.1 announced, and aligns the documentation
with what is published.

### Added

- **Container images.** The server and agent images are published on
  GHCR (`ghcr.io/mariosergiosl/sys-inspector-server`,
  `ghcr.io/mariosergiosl/sys-inspector-agent`) and Docker Hub
  (`docker.io/mariosergiosl/sys-inspector-server`,
  `docker.io/mariosergiosl/sys-inspector-agent`), tagged with the version
  and `latest`, for `linux/amd64`. The guides show how to run the
  published image and how to build it from the repository. Both
  Containerfiles set their own OCI labels (title, description, vendor,
  source, license); before, the images carried the labels of the
  openSUSE base image.
- **Release files.** The GitHub release carries the source distribution,
  the wheel, the CycloneDX SBOM of the release tag, the manuals, the
  public key that signs the release and `SHA256SUMS` with its detached GPG
  signature `SHA256SUMS.asc` (key fingerprint
  `2CB9 39E5 E354 EDE2 CF37 705D 8E6C 7A7E 7A51 75B8`).

### Changed

- **Installation targets.** The installation guide, the READMEs and the
  site list the 15 OBS repositories of the release project: openSUSE Leap
  15.5, 16.0 and Tumbleweed join the list, SLES 15 SP7 uses `15.7` and
  Oracle Linux 9 uses `RockyLinux_9`. The test matrix records the
  installation of the packages from the release repositories.
- **Agent container.** The guides describe the capabilities that
  `run-agent.sh` applies (`BPF`, `PERFMON`, `SYS_ADMIN`, `SYS_PTRACE`,
  `SYS_RESOURCE`, `DAC_READ_SEARCH`), instead of a shorter list, and the
  agent container README no longer says that the container runs
  privileged by default.
- **Manuals.** Version references moved to 2.0.2.

### Fixed

- **Agent enrollment with the server container.** The server container
  had no way to write the entry bundle of the agents: `init-server`
  refused to run as the container user and, run as root, left
  `config.yaml` unreadable by the server after a restart. The container
  entrypoint now writes the bundle (`--bundle-out`, `--server-name`,
  `--server-port`, `--ca`), and refuses a server name that is not in the
  certificate. `SI_TLS_SAN`, set on the first start, adds host names and
  IPs to the certificate; before, it carried only the container names
  and addresses.
- **Agent container provisioning.** The agent container wrote the analyst
  public key to `/etc/sys-inspector`, which in the container is the host
  `/etc` mounted read-only, and provisioning failed on every start; the
  key now goes to `/config`.
- **Dated copies of configuration files.** Two writes of the same file in
  the same second gave the second dated copy the same name, and the write
  failed (`FileExistsError`); the agent container restarted twice on its
  first start. The second copy now gets a `-1` suffix. On Windows the copy
  was also written with CRLF line endings.

## [2.0.1] - 2026-12-17

### Fixed

- **PyPI license classifier.** PyPI refused the 2.0.0 upload because
  `License :: OSI Approved :: GNU Affero General Public License v3 (AGPLv3)`
  is not in its classifier list; `setup.py` now uses
  `License :: OSI Approved :: GNU Affero General Public License v3`, and a
  test checks every classifier against the PyPI list. The code, the
  packages and the documentation are the same as in 2.0.0, which was
  published on GitHub and OBS but not on PyPI.

## [2.0.0] - 2026-12-17

### Migrating from 1.4.1

- **One configuration file and one database per role.** The agent reads
  `/etc/sys-inspector/config-agent.yaml` (`agent.db`) and the server
  `/etc/sys-inspector/config-server.yaml` (`server.db`); each systemd unit
  passes its own `--config`. The 1.4.1 `config.yaml` is no longer read: the
  RPM keeps a changed copy as `config.yaml.rpmsave`, Debian leaves it in
  place, and the installation prints a warning when it finds it. The service
  starts with the new file and an empty database. Copy the server address,
  token and TLS settings to the new file and point `storage.sqlite_path` to
  the old database to keep the history (installation guide, section 8).
- **Daily database timer on upgrades.** `sys-inspector-feeds.timer` is
  enabled on new installations only. A server upgraded from a version without
  it runs `sudo systemctl enable --now sys-inspector-feeds.timer`; the Sources
  screen now says whether the timer is on.
- **Test scenario in the agent package.** `chaos_maker.sh` ships with
  `sys-inspector-agent`, which replaces the former `sys-inspector-scenarios`
  package on upgrade. Run it at least once per agent to measure what the
  collection sees; `daemon.allow_scenarios: false` blocks it on a host.
- **Agent restarts after a Debian or Ubuntu upgrade.** The upgrade stopped
  the agent and did not start it again. It now restarts where the service
  was enabled or running; a new installation still leaves it off until it
  is configured.
- **`general.mode` is required.** The default pointing to the removed
  `snapshot` mode is gone; a file without the mode stops with a message.

### Server databases

- **Sources page.** Shows the command of the installed package, states that
  the agents need nothing for these databases, lists the OVAL product of each
  registered host (the agent now sends `os_id` and `os_version_id`) and the
  command with the missing ones. `--vuln-baixar hosts` downloads the OVAL of
  the registered hosts plus the ones already stored. New
  `sys-inspector-feeds.timer` in the server package: daily, with a random
  delay of up to two hours and catch-up after downtime, running
  `--vuln-baixar hosts --controles-baixar`; enabled on new installations
  only (an upgrade keeps the timer as it was). Air-gapped servers disable it
  and import the files offline (installation guide). The sources page shows
  both update commands, in Portuguese and English. RHEL 10 and its rebuilds, Fedora and Amazon Linux 2023 have no OVAL
  source mapped yet (Red Hat publishes OVAL only up to RHEL 9).

### Fixed after the 2026-12-11 code audit

- **Server intake.** The capture PID comes only from the process key, never
  from the body, and process fields, metrics and finding summaries are checked
  by type when stored and when read; one hostile capture no longer breaks the
  dashboard, history or reports. Ingestion is confirmed by digest and
  deduplicated per agent.
- **Server routes and forms.** A purged capture answers 410, an undecryptable
  one 500, a failed report 500 and another host's capture 404, each with its
  own message. `/log` and `/timeline` match exactly; a typed `GET /logout`
  shows the sign-out button; an action sent with an expired session returns
  to its screen with a notice. Label and escalation forms refuse invalid
  fields and keep the previous values.
- **Enrollment.** An unbound enrollment token is refused (409) for an agent
  that already has an active certificate; the refusal is logged and the
  certificates screen and the agent explain it.
- **Agent.** Host files are read through `/proc/PID/exe` and `map_files`,
  without following links and only when they are regular files. Only an
  exec event changes a process command line and parent, so a thread name no
  longer replaces the process. `(systemd)` and `(sd-pam)` are known credential
  changers. The interpreter check also uses the executable and the full
  command line. A restart queued with other commands runs after them. A local
  database that cannot be opened says whether the folder is read-only, and
  restarts are spaced. Persistence finding titles and descriptions, and the
  descriptions and recommendations of the other collectors, detections and
  correlations, follow the screen language; the stored text does not change.
- **Test scenario.** Ships with the agent and can be blocked per host
  (`daemon.allow_scenarios: false`), with the dashboard button disabled there.
  The scenario folder is created by `mktemp -d` (`0700`), the modules find it
  through `SI_CHAOS_DIR`, and the demo kernel module is looked up in
  `SI_ROOTKIT_KO` and `/usr/share/sys-inspector/rootkit_demo/`. The detection
  check takes the process list at the start and at the end of the window.
- **Backup and restore.** Only files named by configuration keys of the tool
  enter the copy; tripwires and host files such as `/etc/shadow`, `/etc/ssh`
  or the cron and systemd folders never do, and the restore refuses a
  manifest that writes to them. Each file is copied before it is hashed, the
  check and the restore stream the members instead of loading them, and the
  `.parcial` file is removed on any failure.
- **Custody.** A series whose first record points to a capture outside the
  database is reported as starting before it, not as a break.
- **Dashboard.** The second factor logs refusals and successes and refuses a
  new setup while it is on. Profile buttons name the action, the change is
  announced and a change to the same profile does nothing. Account and user
  administration texts follow the screen language. The daily timeline is
  aggregated in the database and streamed. The compliance list shows how many
  rules were evaluated. The OCSF export marks a cut at the event ceiling and
  filters hosts and types in the query. The translation of large pages no
  longer walks every template for every text (40 s to 1 s on a synthetic
  page). The queue shows capture, cadence and priority buttons for profiles
  allowed to command.
- **Documentation and configuration.** Key names of the install guides,
  custody field `agent_key_event`, server dependency `python3-Werkzeug`,
  agent dependency `libbpf1`, operator manual routes, retention defaults per
  capture type, backup contents, feeds unit account, enrollment token binding
  and GDPR coverage in Portuguese now match the code. `conf/config.yaml` lost
  the sections only the removed modes read and shows the optional keys of the
  reference. The infrastructure guide has the consumption measured in the
  lab per agent and on the server. The install helpers check Werkzeug and
  libbpf instead of Flask, the quality workflow runs with a read-only token
  and bare `except` clauses are gone.
- **Restore on the server checks the destinations against this server.** A
  copy whose configuration pointed a key or certificate to a system file
  (for example under `/etc/ld.so.conf.d`) was written there, because the
  allowed paths came from the copy itself. A direct restore now accepts only
  the tool folders and the paths the configuration of this server cites;
  anything else stops before writing and points to `--restore-root`.
- **Main screen at 1280 pixels.** The command queue counter went to a second
  line, clipped in the compact view, and the table was wider than the
  screen; the action column is wider and the counter stays beside the
  buttons. The silent-agent age and the tag filter hint follow the screen
  language.
- **Accents of the report prose.** File names, paths and hyphenated words
  are no longer accented, notices built from parts get the accents, script
  literals that are status codes stay as they are, and more Portuguese
  texts of the interface are accented.
- **OBS release service.** The versioned `_service` extracts
  `packaging/obs/` with the spec, so the Debian and Ubuntu targets get their
  `.dsc` and `debian.*` files, and sets the version after the extraction.
- **Distribution matrix.** The infrastructure guide no longer lists the
  former `scenarios` package; `chaos_maker.sh` ships with the agent. The
  SLES 16.0 and 16.1 rows record the OBS packages installed and measured on
  2026-12-14, instead of a pending test.
- **SLES 15 SP7 packages.** The OBS target `15.7` builds against the SLE 15
  SP7 Basesystem and Development Tools update repositories, which carry
  `libexpat1` 2.10; SLES 15 SP7 installs from `15.7` instead of the SP6
  package. The `15.4`, `SLE_15_SP1` and `SLE_15_SP2` targets and the 32-bit
  Tumbleweed build are dropped.
- **Version option.** `sys-inspector --version` (or `-V`) prints the version
  from `src/version.py` and exits, even on a host where the dependencies are
  still missing.
- **Client-data guard.** `pre-commit` and `pre-push` hooks refuse commits and
  pushes that carry data of the environments where the tool runs, and
  `tests/test_client_data.py` checks every tracked file. The patterns stay
  outside the repository; CI reads them from the `CLIENT_DATA_PATTERNS`
  secret and skips the check with a warning when it is not set.

### Interface language

- **English mode without Portuguese leftovers.** Every screen and route of
  the server, the report, the executive report, the packages page and the
  three-layer view now render the interface in English when English is
  chosen: menu, page titles, badge labels and tooltips, custody and access
  lines, the command progress on the manager, and the texts built by the
  JavaScript. Data collected from the host (command lines, paths, package
  names, messages written by the agent) stays as collected. Portuguese keeps
  its accents. A regression test renders each screen in English and fails on
  any Portuguese word outside the collected data.
- **Catalog reports in English.** `/relatorios/<key>` shows the transparency
  notices, notes, summary labels and the states written by the server in the
  cells (situation, chain, recommendation, KEV) in English; CSV and JSON keep
  the stored text, and host data stays as collected.
- **Custody status in English.** The first valid capture stays "met" when the
  interface is in English (the status was computed from the translated text).
- **Agent texts in the interface language.** The SCAP evaluation reason and the
  "credential file opened by an unexpected program" finding are recorded with a
  template and its variable parts, and the server shows them in Portuguese or
  English. The recorded text does not change (CSV, JSON, API), and captures
  recorded before this version are recognized by their text.
- **Capabilities and evaluation request in English.** The Capabilities screen
  (headers, badges, states, on-demand collections, packages missing from a
  distribution) and the result of the last OpenSCAP request follow the
  interface language. Long agent templates are no longer skipped by the
  translation.

### Reports and screens

- **Visual identity.** The panel serves `/favicon.ico` and `/favicon-32.png`
  without login (cached for one day) and links them from every page. The
  login page shows the mascot above the form. Every panel screen, the
  technical report and the catalog reports show the geometric mark to the
  left of the two title lines; in the exported reports the mark and the
  favicon are inline, so the files still open offline. The images come from
  `docs/assets/branding/` through `tools/gera_marca.py`, which writes them as
  a Python module, so the RPM, DEB and PyPI packages carry them without
  extra rules.
- **Readable packages.** The Packages column of the vulnerability
  prioritization and package integrity reports shows "name version (fix:
  version)" instead of the raw record.
- **Touched controls with names.** The controls matrix counts the controls
  touched per framework in the summary and lists each one with its name, the
  techniques and the number of hosts.
- **Compliance screen for all hosts.** `/conformidade` lists every host with
  the number of OpenSCAP evaluations, the last one, its failed rules and the
  last request, with the reason when it failed.
- **Report cards that need a host.** The Open button stays disabled until a
  host is chosen (it returned HTTP 400).
- **One banner per running request on the dashboard.** Besides the test
  scenario banners, every request in the queue or on the agent (scan,
  capture, restart) gets a line above the host table with the host and the
  request steps on one line, colored by stage, kept 2 minutes after the
  outcome; the group and the notice box collapse with the same arrow as the
  host table. The scan result on the host row follows the interface language.
- **Browser tests for the dashboard script.** The scroll restore, the notice
  box, its collapse button and the refresh are measured in headless Chrome
  or Chromium (skipped when neither is installed).
- **Dashboard keeps its scroll position** after a command is sent from the
  host list; the confirmation and the running-command banners, at the top of
  the page, are repeated in a box fixed below the menu while they are out
  of view, refreshed with the page and with a button to collapse it.
- **Default OpenSCAP profile that the host does not have.** When the request
  uses the server's default profile and the host content lacks it (RHEL 9 and
  10 content, as on AlmaLinux and Rocky Linux, has no `standard`), the agent
  runs the first of `standard`, `cis_server_l1`, `cis_level1_server`, `cis`
  `pci-dss` and `pci-dss-4` (SLES 16 content) that exists and records the
  requested one; the compliance
  screen shows the substitution. A profile chosen on the screen is still
  refused with the list of available profiles.
- **Test scenario cleanup ends the container fallback.** Without podman or
  docker, the namespace started by the container module survived the
  cleanup and delayed the agent stop by 90 s.
- **Translation templates in linear time.** Matching an interface text
  against a template with several values no longer backtracks; a long text
  that almost matched took seconds per text.

### Packaging

- **Agent packages outside SUSE.** `sys-inspector.spec` builds the agent, with
  the test scenario, for the Red Hat family (RHEL, Rocky Linux, AlmaLinux,
  Oracle Linux), Fedora and Amazon Linux 2023, with the package names of each
  family; the server subpackage stays SUSE-only. New `packaging/obs/` with the
  Debian and Ubuntu packaging (`sys-inspector`, `sys-inspector-agent`). `bpftool` is called by its path, since the OBS
  build user has no `/usr/sbin` in `PATH`.

### Legal

- **Contributor License Agreement, trademark and commercial licensing.** New
  `CLA.md` (individual and corporate, the contributor keeps the copyright and
  grants the maintainer the right to distribute under the AGPL-3.0-only and a
  commercial license); `CONTRIBUTING.md` requires it for external pull
  requests. `TRADEMARK.md` refers to the AGPL-3.0-only and gives the contact
  sys-inspector@nordico.club, also the e-mail channel of `SECURITY.md`.
  `setup.py` declares `AGPL-3.0-only` and the `(AGPLv3)` classifier. READMEs
  gain the commercial licensing, support and services section;
  `.github/FUNDING.yml`; Rounds J and K in `ROADMAP.md`.

### Security

- **Agent signature checked by the server, and optional RFC 3161 timestamp.**
  The server keeps each agent's signing public key (`agent_signing_keys`,
  copied by `tools/copiar_sqlite_para_postgres.py` and included in the
  backup), registered with `--register-agent-key` or on the agent's first
  capture when the key matches the fingerprint in the record. Each custody
  record is checked at storage time and in the chain check: verified, invalid,
  key mismatch, no registered key or unsigned. A different key never replaces
  the registered one; it stays pending until `--approve-agent-key`. The
  optional timestamp (`custody.tsa`, off by default) is requested in its own
  queue, with TLS 1.2 or later and redirects refused; an unreachable TSA is
  logged and never delays or rejects a capture. The token covers the SHA-256
  of the agent record with its signature and is checked offline (digest and
  `openssl ts -verify` against `ca_cert`). Shown in the Coleta e Custodia tab,
  the `/custodia` screen, the custody certificate and the CASE/UCO export
  (`DigitalSignatureInfoFacet`).

- **Dashboard headers from the ZAP baseline.** The `Server` header no
  longer carries the product and Python versions; `Cache-Control` is
  `no-store, no-cache, must-revalidate`; `Permissions-Policy`,
  `Cross-Origin-Embedder-Policy`, `Cross-Origin-Opener-Policy` and
  `Cross-Origin-Resource-Policy` were added. Accepted with reason: the CSP
  keeps `'unsafe-inline'` (reports carry inline script and style), and the
  forms rely on the `SameSite=Lax` session cookie and `form-action 'self'`
  instead of an anti-CSRF token.
- **Report and index hardening from the audit.** The SQLite to PostgreSQL copy
  carries the vulnerability index; purged or archived captures leave the index
  queue and lose the encrypted detail; the index, the evolution series and the
  custody reads page or stop at a limit, and the report says when the limit is
  reached; configuration values whose key names a password, token or secret
  are hidden at any depth; CSV cells starting with any whitespace before a
  formula are protected; an unknown capture time is left out of CASE/UCO
  instead of 1970-01-01; alerts sent over HTTPS require TLS 1.2 or later.
- **Backup, restore and cold archive read archives defensively.** Only regular
  files are accepted, with a cap on the number of members, on each member and
  on the manifest; a member is read by its declared size, never by the cap. A
  restore path with `..` or outside the restore root is refused, and files are
  created exclusively, without following links.
- **Host logs are bounded and masked.** journald is read with a line limit and
  a 16 MB output cap, invalid UTF-8 no longer stops the reading, the audit log
  is opened without following links and only as a regular file, and
  passwords, secrets and Bearer tokens are masked in messages and fields.
- **API tokens follow the user.** Deactivating or reactivating a user revokes
  the user's API tokens, a user with a forced password change cannot use a
  token, and an admin can revoke all tokens of a user. More than 20 refused
  attempts in 60 s on the token routes answer 429. Writing labels requires the
  command role. The Telegram secret file warns when it is not mode 0600.
- **Smaller fixes from the audit.** The API refuses NaN and infinite numbers and
  limits the history query in SQL; the Health page no longer escapes its own
  date markup; label writes for an unknown agent answer 404; metric labels and
  help escape carriage returns; a finding without fingerprint gets a distinct
  STIX identifier; the SQLite to PostgreSQL copy carries the API tokens, labels
  and archive tables; the ZAP job writes its report to the runner temporary
  folder instead of making the checkout world-writable.

- **Self-signed certificate issued to the host.** The certificate was issued to a
  fixed name, valid for 825 days, without the host addresses, so the browser
  refused the server reached by its IP. It is now issued to the host FQDN, lists
  the short name, the FQDN, `localhost`, `127.0.0.1`, `::1`, the host addresses
  and the names in the new `server.tls_san` key, carries the server key usages
  and is valid for 398 days. `--regen-tls-cert` issues a new pair and keeps the
  previous one with a date suffix; two runs in the same second keep both
  previous pairs, a failed issue puts the previous pair back, the total validity
  no longer exceeds 398 days by one minute, and the message names the agent key
  `daemon.verify_tls`.
- **XML declarations split across short reads and in UTF-16 are refused**, a
  product name ending in a line break is refused, and a boolean clock offset is
  "not measured".
- **The ISO/IEC 27001 list in the controls tab no longer shows "None".** The
  NIST workbook writes "Mandatory Clause: None" when no clause applies; those
  entries are no longer read as items.
- **Probe engine behind an interface (internal).** The collector engine no
  longer calls BCC directly: loading, attaching, channels, counters and
  cleanup live in `src/probes/backend.py`, the first step to the libbpf/CO-RE
  engine. No behaviour change: same 37 probes and 13 maps on kernels 6.4 and
  5.3.18.
- **The agent refuses a host it cannot capture on, and says why.** Before
  writing any key or database it checks Linux, Python 3.6, kernel 4.1 or newer
  (eBPF with kprobes, per the BCC install guide), root, `python3-bcc` and the
  running kernel headers (`kernel-devel` or the built-in kheaders); each missing
  requirement is printed with what was found and what to do, the exit code is
  78 and the systemd unit does not restart it in a loop. Kernels before 5.3
  start with a warning: not validated in the lab.
- **Who accessed the evidence is recorded.** Every time the server decrypts a
  capture (report on screen or file, executive, three layers, packages, SBOM,
  process detail, comparison, timeline) it records time, user, origin, route
  and action, in rows chained by SHA-256. The Collection and Custody tab shows
  the count, the last accesses and whether the chain checks; an altered or
  deleted row shows as a problem (RFC 3227 4.2, CPP art. 158-E).
- **Three-layer view and packages page, findings of the live test.** "Only
  linked" turns on by itself on click, is disabled without a selection and no
  longer empties the whole-capture blocks; a section without linked items says
  so; single page scroll; the bar text separates title and detail. Packages
  show the CVSS of each CVE and collapse beyond five; the key filter is "Chave
  GPG" with the count per key; a `#cve=` link to a CVE to be checked opens
  the collapsed block.
- **PostgreSQL container on openSUSE.** `docker-compose.yml` now takes
  `registry.opensuse.org/opensuse/postgres:16`, like the server image; the
  data volume moves to `/var/lib/pgsql/data`. An existing `si-pg` volume
  from the Docker Hub image is not read by the new one: copy the data with
  `pg_dump` before switching.
- **Configuration and READMEs for the new server features.** `config.yaml`
  gains the `packages` section (agent inventory) and the `vulnerability`
  section (priority thresholds, with the rule written next to them). The
  READMEs show the vulnerability and control commands, the new screens, the
  certificate contents, `server.tls_san`, `--regen-tls-cert` and the path
  with a certificate signed by your CA; the HTTPS section no longer shows
  `network.tls_enabled`, which the code stopped reading.
- **`--vuln-*` and `--controles-*` on the same command line both run.** The
  first one used to exit and the second was ignored without notice.
- **Packages page.** The report bar and the Vulnerabilities tab lead to
  `/pacotes/<uuid>`: the full package inventory of the capture with processes,
  listening addresses, CVEs, signing key, vendor and license, search, filters,
  sorting and the two SBOM downloads.
- **Three-layer view: easier to follow.** Fixed selection bar with the counts
  per layer, "only linked" toggle, per-column scrolling, the clicked item
  distinct from the linked ones, repeated forensic actions grouped, keyboard
  activation by Space and readable printing.
- **Downloaded file names in UTC.** The report and the SBOM carry the
  collection time in UTC (`...Z`) in their names.
- **SBOM download and sources screen.** The SBOM of the capture downloads as
  CycloneDX 1.5 or SPDX 2.3 JSON (`/sbom/<uuid>`), named by host and collection
  time. The new **Fontes** screen (`/fontes`) lists each stored
  base with items, content date, age, SHA-256, origin and attribution, and the
  command for each missing type.
- **Three-layer view of a capture.** A new page, opened in a new tab from the
  report bar (`/normas/<uuid>?capture=<id>`), shows the technical fact, the
  response and custody and governance side by side; clicking an item highlights
  what links to it by technique, process or CVE in the other layers. What is
  not measured (SCAP, SSVC, NIST SP 800-61) is written as such.
- **Collapsed blocks where the tab opened on detail.** The control cards
  start collapsed, one line per technique with the counts and the jump buttons,
  and open when reached from another tab ("Expandir todas" and "Recolher todas"
  at the top); the blocks that explain a tab (standards, sources, criteria, the
  LGPD reference, the ATT&CK catalog source) sit at the top of it, collapsed,
  with the content after them; the test scenario check is collapsed and opens by itself when a
  generated artifact was not detected.
- **Findings and ATT&CK tabs on the pattern of the new tabs.** Findings
  opens with a summary line (findings, with process, with technique, sources)
  and shows "confidence not declared" when the collector did not declare it.
  ATT&CK opens with a summary and a compact matrix by tactic, each card counts
  its D3FEND defenses, 800-53 controls and CIS safeguards, and a collapsed block
  gives the catalog source.
- **One visual language across the tabs.** Priority, severity and state are
  coloured pills; the controls tab is one card per technique; every jump button
  shares one style; the destination of a jump keeps an outline and stops below
  the fixed header; the jump notice moved to the bottom of the page; the
  processes filter bar wraps instead of hiding CLEAR; dates and PIDs no longer
  break; the empty filter says "No finding for PID 1797".
- **Smaller report.** The explanation of each quiet probe signal, the same for
  every process, now comes once per report and fills the line when the block is
  opened or printed. In the 39.7 MB report measured on 2026-11-27 it was 18% of
  the file.
- **Navigation between the report tabs.** Each finding has one button per tab
  where the same case appears (Processes, Vulnerabilities, Collection and
  Custody, Controls and Response, ATT&CK); a destination with no link is shown
  greyed out with the reason. The vulnerability rows, the controls rows and the
  technique cards lead back. The "How to read" strip covers the six tabs. The
  vulnerability, custody and controls tables use the full width, links are
  lighter on the dark background, the state column no longer wraps, and the
  controls tab lists one item per line, with the D3FEND tactics in matrix order
  and their meaning.
- **A process whose signal field has only bits this version cannot name now
  shows a "signal not recognized" badge** with the value, instead of no badge.
- **Wording.** The kernel taint finding says "tainted" instead of a
  translation that read wrong in Portuguese, and the remaining wording outside
  the project vocabulary and the personal references listed by the audit were
  replaced.
- **Vulnerability and control sources: limits and safe parsing.** Compressed
  files are read with a ceiling on the uncompressed content (2 GiB; the largest
  file measured, the SLE 15 SP6 OVAL, has 240 MB), each XML inside the NIST
  workbook has a 64 MiB ceiling, and any `DOCTYPE` or `ENTITY` declaration is
  refused before parsing, which closes entity expansion on the older expat of
  Python 3.6. Downloads follow redirects only to `https://`, every HTTP
  response is closed, and the D3FEND technique id is checked before it goes
  into the URL.
- **The "Collection and Custody" tab no longer claims what was not measured.**
  The integrity line said the capture was signed and checked on recording, but
  the server holds only the fingerprint of the agent key and never checks the
  signature; the line now lists content, chain link, key and signature states
  as measured. Content not checked for lack of the analyst key, a clock offset
  marked as measured with no value, and a capture without network data are
  "not measured" instead of "met".

- **`server.allowed_agents` now restricts the agents.** The key was in
  `conf/config.yaml` ("Empty = Allow All") and no code read it. A non-empty
  list now limits the agent API (check-in, ingestion, command result) to the
  listed UUIDs: any other agent gets 403 and a `[SECURITY]` line in the log,
  after the token check. An empty list keeps accepting every agent. The list
  is read on each request, so a configuration reload applies it.
- **The server container asks for a login from the first start.** The template
  had the panel authentication off and the guide published port 8443 on every
  interface. The entrypoint now writes the hash of a random dashboard password
  (user `admin`, password in `/etc/sys-inspector/dashboard-password`, mode
  0600, never in the log), the guide publishes on `127.0.0.1` and says when to
  publish on another interface, the image carries `tools/gen_password.py`, and
  `umask 077` holds on every start, not only the first. A `.dockerignore` keeps
  local state (`.git`, `data/`, keys, `__pycache__`) out of the build context.
- **Values from a finding no longer enter the JavaScript of a click handler.**
  The ATT&CK technique, the severity and the PID list went inside
  `onclick="f('...')"`; HTML escaping does not protect there, because the
  browser decodes `&#x27;` back to a quote before the script runs, and a
  technique like `T1');...//` executed code when clicked. The value now goes
  in a `data-` attribute and the handler reads `this.dataset`. The command name
  in the agent sentence of the Manager is escaped when it is not a known one.
- **A program named like a credential tool is no longer trusted by name
  alone.** Reading `/etc/shadow` was ignored when the executable was called
  `sshd`, `passwd` and similar; a copy in `/tmp` or `/dev/shm`, a binary
  deleted from disk or a `memfd` with `exec -a sshd` passed. The name counts
  only for an executable in a system directory that is still on disk.

- **Panel actions are POST only.** `/cmd`, `/cmdcancel`, `/cmdclear` and
  `/priority` answer 405 to GET: a link opened in another tab, a browser
  prefetch or an image on a third-party page queues nothing. The buttons stay
  links in the HTML and a small script sends them as a form, still behind the
  same-origin check. After the action the browser returns to the screen it
  came from (same host only), with a one-time notice of the outcome.
- **The test scenario asks for confirmation before it counts.** The dialog
  says it must run only on a disposable lab host, that it plants attack
  artifacts and a demo kernel module that taints the kernel until reboot, and
  that it fires the alerts of any active EDR or antivirus. Restarting
  the agent and clearing its queue also ask first.

- **Panel actions only from the panel itself.** `/cmd`, `/cmdcancel`, `/cmdclear`
  and `/priority` are links, and with Basic authentication the browser sends
  the credential on a request fired by any other page (a test scenario as
  root or an agent restart). They now require `Sec-Fetch-Site` same-origin, or
  an `Origin`/`Referer` from the same host, and answer 403 otherwise.
- The redirect after cancelling a command no longer copies the URL into the
  `Location` header; the agent id is validated.
- The ingestion token is compared in constant time.
- An agent can only close its own commands: the result is matched against the
  agent that received the command.
- The decrypted report is rendered into a private temporary file
  (`mkstemp`, mode 0600) instead of a predictable name in `/tmp`.
- The server listens on `network.bind_address` instead of always `0.0.0.0`.

- **Agent ids are validated at ingestion.** The `agent_uuid` sent in the body
  became a database key and appeared in links and text on every screen; any
  text was accepted, so a token holder could plant markup in the analyst's
  panel. Ids outside letters, digits and hyphen are refused with 400.
- Host data in the dashboard and in the report is escaped: hostname and agent
  id in the hosts table, the timeline pivot link, disk names, mount points,
  models and HCTL from `lsblk`, security context, cgroup path, network error
  counters, process start time and duration, and the host name in the report
  corner. The disk toggle receives the sanitized name instead of the raw one.
- The agent id check uses `\Z`: with `$`, an id followed by a line break
  passed and the break reached the `Location` header.
- Security headers on every response: `Content-Security-Policy`
  (`frame-ancestors 'none'`, no external loads), `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store` and
  `Strict-Transport-Security`.
- TLS 1.2 minimum on the server and on the agent.
- Request bodies are capped (256 MB) and a decompressed capture is capped
  (512 MB); a few KB that expanded to gigabytes no longer reach memory.
- `/diff/<uuid>` only compares captures of the agent in the URL.
- Private keys (agent identity, analyst key, TLS key) are created with mode
  0600 from the first byte, instead of `open` followed by `chmod`.
- The webhook accepts only `http` and `https`, does not follow redirects, and
  the Telegram token is removed from log messages; certificate verification
  for `api.telegram.org` is always on.
- The test scenario log in `/tmp` is created with `O_EXCL` and `O_NOFOLLOW`,
  and the scenario duration is limited to 30 to 3600 seconds.
- The decrypted report temporary file is removed even when report generation
  fails.
- The legacy `/upload` route no longer echoes the exception text in an
  unescaped body.

### Added

- **Interface in Brazilian Portuguese with accents, and in English.** The
  labels of every screen, of the login, of the Packages page, of the 3-layer
  view and of the agent report come from one catalog, including sentences
  with a value in the middle; collected data (table cells, code) is never
  translated, and CSV and JSON keep the base text.
- **Installation manual by role and architecture map** in `docs/en` and
  `docs/pt-BR`, with the certificate signed by the company CA as the
  recommended path.
- **Reports screen (`/relatorios`) and command line reports.** 26 reports and
  the OCSF and CASE/UCO exchange formats, in seven sections, with one HTML
  layout (scope, date, version, SHA-256; PDF from the browser print), CSV and
  JSON. Each card shows what the report is for, the standards it supports and
  the teams that use it (Blue, Red and Gray Team, plus the section audience),
  with a Time filter and sections that fold, the state kept in the browser.
  HTML tables stop at 200 rows with links to the full CSV and JSON. On the
  command line: `--report`, `--report-list`, `--report-format`,
  `--report-output` and `--report-index`, which fills the vulnerability index
  (counts in clear, detail encrypted) with every capture not yet indexed.
  Prioritization shows an approximated SSVC; the incident report lists the
  LGPD and GDPR references (articles 32 to 34).
- **What a host needs installed, per distribution.** OpenSCAP (`oscap` and the
  SCAP content), YARA (`yara-python`) and the test scenario tools have the
  package and the install command for each family (zypper, dnf, apt), checked
  in the repositories of the lab distributions. The agent reports in its
  capabilities whether `oscap`, the SCAP content and the YARA module are
  present; the Capabilities screen has a "Collections that need packages"
  column with what is missing on each host and how to install it, and the
  missing scenario tools carry the same instruction. When the content package
  is installed without the file of that distribution version (Debian 13 and
  Ubuntu 24.04, whose packages stop at Debian 12 and Ubuntu 22.04), the screen
  and the request outcome say that reinstalling does not help, list the files
  present and point to `daemon.scap.datastream`; a file set there counts as
  the SCAP content.
- **Compliance screen redesigned.** Compliance rate of the last round (passed
  over passed plus failed) with a bar and cards; rules outside the profile are
  only a note. Failed rules in a table with severity, domain (from the rule ID
  prefix), title with the ID below and "seen running", with search and filters
  by severity and domain; the server now keeps title and severity of the
  failed rules of each new round. A profile selector next to "Avaliar agora";
  the profiles already evaluated only filter the list of rounds. Drift without
  change is one line. The requirements box shows what the agent reported as
  present, collapsed when everything is there; a failed request is shown in red
  with the exact reason and the instruction, without the 300-character cut.
- **OpenSCAP from the Hosts screen.** Two Action icons: request an evaluation
  (asks for confirmation, like the test scenario) and open the Compliance
  screen. While a request is waiting or running, the evaluate button is off.
- **Remediation script file name** carries host, round date and time (UTC) and
  agent UUID: `openscap-correcao_<host>_<YYYYMMDD-HHMMSSZ>_<uuid>_rodada-<n>.sh`
  (or `.yml`).
- **Hosts screen list filters and sorting**: status, severity and a search
  box, click on a column to sort (pinned hosts stay on top, moving a row by
  hand turns sorting off), all kept in the browser.

- **Read-only API** under `/api/pub/v1` (hosts, captures, one capture,
  findings), JSON, authenticated by Bearer tokens created on the Conta screen.
- **Prometheus metrics** at `/metrics` (same tokens) and the same numbers on
  the Saude screen, including `siem_events_dropped_total`.
- **SIEM output**: findings as CEF over syslog RFC 5424 (UDP, TCP or TLS),
  section `siem`, off by default; background queue of 1000 events, backoff
  from 5 s to 300 s when the SIEM does not answer, IPv6 for UDP, repeated
  findings suppressed within `repeat_window`.
- **STIX 2.1 export** of the findings of a capture, from the report bar.
- **Host labels** (environment, criticality, owner) and label filters on the
  Hosts screen.
- **Host logs on the timeline**: journald and auditd of the capture window
  (`forensics.host_logs`).
- **Backup and restore** of the server (`--backup`, `--backup-check`,
  `--restore`, `--restore-root`, `--force`).
- **Cold archive** of old captures (`--archive-cold`, `--archive-older-than`,
  `--archive-agent`, `--archive-check`, `--archive-restore`); the database
  keeps the custody record and the result reports how many captures became
  tombstones. Archive problems and chain breaks that already existed are
  reported separately. Restore measured in the lab: 538 captures returned.
- **`network.public_url`**: base of the links in alerts; without it, a
  wildcard bind falls back to the host FQDN with a warning.

- **Package inventory in every full capture (C-067, C-069).** The agent sends
  the installed packages (rpm or dpkg: name, epoch, version, release,
  architecture, vendor, license, install time and, for rpm, the key that
  signed the package), the distribution identity from `/etc/os-release` (ID,
  VERSION_ID, CPE_NAME) and, for each package, the processes running a binary
  or a library of it, including the processes that still map a copy of a file
  already removed from disk (an updated library still loaded in memory).
  Measured on openSUSE Leap 15.6: 2269 packages, 223 in use, 1.0 s on the first
  capture and 0.6 s on the next ones, 41 KB after the compression the capture
  already applies. `packages.enabled: false` turns it off. The block also lists the sockets each process listens on
  at capture time (TCP LISTEN and bound UDP, from `/proc/net` and the process
  descriptors), including the services that were listening before the window;
  it matched `ss -ltnup` on the lab host, in 8 ms. File owners come
  from `rpm -qf` in batches, with a marker file between paths, because rpm
  4.14 writes a missing path only to stderr and breaks the alignment.
- **Vulnerability data and SBOM on the server, first part (C-067, C-068).**
  `src/core/vulndb.py` stores the OVAL of SUSE and openSUSE, the EPSS of FIRST
  and the KEV catalog of CISA, downloaded on command or imported from a file,
  with SHA-256, date, origin and the attribution each source asks for; the
  data is never bundled. The OVAL is evaluated against the inventory: the
  version comparison follows rpm and matched `rpm.labelCompare` of rpm 4.14.3
  on 21636 pairs, 1540 of them pairs of an installed and a fixed version; the
  evaluation matched `oscap` 1.3.5 on all 9139 definitions of openSUSE Leap
  15.3 (8 true, 9129 false, 2 not evaluated) and on a sample of 1382 of Leap
  15.6. Each finding carries CVSS 3 and 4, EPSS, KEV, the processes using the
  package and a priority. `src/core/sbom.py` writes CycloneDX 1.5 and SPDX 2.3
  JSON with a purl per package, validated against the official schemas.
- **"Vulnerabilities" tab in the capture report (C-151).** One row per CVE of
  the capture, by priority: severity, CVSS (4.0 when the source has it, else
  3.1), EPSS, KEV (with the CWE the catalog gives), installed and fixed
  version, and the use in that capture (processes, binary executed, removed
  copy still in memory, process listening on the network, with the addresses), with the same
  "show process" jump of the findings. Quick filters for KEV, in use and
  listening. The sources used (product, content date, origin, SHA-256) and the
  attribution each one asks for are on the tab; packages signed by another key
  are in a collapsed block, marked "to check". When the capture could not be
  evaluated, the tab says why and the label says "not evaluated", never zero.
  The server keeps the result per capture and source version.
- **"Controls and Response" tab in the capture report (C-183, third layer).**
  `src/core/controls.py` links each ATT&CK technique of the capture to MITRE
  D3FEND countermeasures, to NIST SP 800-53 Rev. 5 and CIS Controls 8.1.2
  (Center for Threat-Informed Defense mappings, Apache 2.0) and, through the
  800-53 controls, to NIST CSF 2.0, ISO/IEC 27001:2022 and PCI DSS (NIST
  informative references). Each base answers linked, no control published, or
  outside the base; a base not stored is "not evaluated". LGPD has no published
  mapping and appears as the tool's own reference. The server downloads the
  bases on command (`--controles-baixar`) or imports a file
  (`--controles-importar`, `--controles-tipo`); `--controles-situacao` lists
  them. `vulndb.Fontes` now reads types, readers, addresses and attribution
  from class attributes, with the same values, so the control bases reuse its
  storage.
- **OVAL constructs the reader does not evaluate are "not evaluated".**
  `extend_definition`, the `XOR` and `ONE` operators and a test with more than
  one state made the definition true or were ignored; inventory definitions
  are no longer listed as vulnerabilities. None of these appear in the SUSE
  OVAL files of Leap 15.3, Leap 15.6 and SLE 15 SP6 (measured on 2026-11-26).
- **Kernel definitions now carry the package.** SUSE marks the kernel with
  `check="none satisfy"`; true, the definition came out without package, so
  without use and listening data. The installed packages and the fixed version
  are now the evidence.
- **Listening addresses from every process of a package.** The agent keeps up
  to 20 PIDs per package; the listening address now comes from all of them,
  and the PIDs that listen come first. On Debian and Ubuntu the file owners are
  looked up with one `dpkg -S` per batch instead of one per path.
- **Vulnerabilities tab edges.** Processes shared by packages of the same CVE
  are counted once, a cut list says "at least", CVSS 0.0 is shown, the
  "Show process" button needs a PID, and the jump to the tree uses the first
  PID still present in the capture.
- **D3FEND download keeps partial results.** A technique that fails (404, 429,
  network) no longer stops the others; it is stored as not obtained and the
  tab shows "not evaluated" for it.
- **Smaller fixes.** Temporary files of the source store are removed on
  failure, product names cannot start with a dot, UDP sockets on port 0 are not
  listed as listening, SBOM purls sort qualifiers by key and omit `@` without a
  version, the batch insert of the PostgreSQL layer rolls back when the cursor
  cannot be created, the source cache and the server source objects are
  guarded by locks, and reading `/etc/os-release` and `/proc/<pid>/maps` no
  longer fails on a byte that is not UTF-8.
- **Downloads with the tool's own User-Agent.** `--vuln-baixar` and
  `--controles-baixar` send `sys-inspector/<version>`: csrc.nist.gov answered
  403 to the default `Python-urllib` User-Agent (measured on 2026-11-26).
- **"Collection and Custody" tab in the capture report (C-183, first layer).**
  `src/core/standards.py` is the central catalog of the standards the tool
  relates to. Its first layer lists what the collection and custody standards
  ask for (RFC 3227, ISO/IEC 27037, 27042 and 27043, NIST SP 800-86 and
  800-92, Brazilian CPP arts. 158-A to 158-F), each with the section or
  article and the excerpt read, and measures each requirement in the capture
  in three states: met, with a problem, not measured. It is technical evidence
  of the capture, never a statement of legal compliance. The record of who
  opened a capture is not kept yet, and the tab says so.
- **Commands for the vulnerability data:** `--vuln-baixar [PRODUCT ...]`
  downloads EPSS, KEV and the OVAL of each product; `--vuln-importar FILE
  --vuln-tipo {oval,epss,kev} [--vuln-produto P]` imports a file;
  `--vuln-situacao` lists what is stored. A file that fails the check never
  replaces the source already stored.

- **PostgreSQL as the server database (C-092).** `storage.type: postgresql`
  with `storage.postgresql_dsn` puts the captures, the ingestion queue, the
  commands, the timeline and the retention on PostgreSQL; SQLite stays the
  default, and the agent always keeps its local queue in SQLite (an agent
  configured with `postgresql` refuses to start). The password never goes in
  `config.yaml`: it comes from `passfile=`, `PGPASSWORD` or `~/.pgpass`, and
  is removed from every message that shows the address. The modules keep their
  SQL; the connection of `src/core/sqldb.py` behaves like the sqlite3 one
  (implicit transaction only before writes, one savepoint per statement so a
  failed statement does not invalidate the transaction, rollback on close
  without commit, NUMERIC as int or float) and translates the schema (`REAL`
  becomes `DOUBLE PRECISION`, which keeps the fraction of the epoch; the
  `AUTOINCREMENT` key becomes an identity column; `CURRENT_TIMESTAMP` writes
  the same UTC text SQLite writes; foreign keys, never enforced by SQLite, are
  not created). Driver: `python3-psycopg2`. Measured on PostgreSQL 16.13 in the
  lab: the same sequence of operations of the six database modules gives the
  same answers on both engines, and 19 of the 20 dashboard pages, served from
  the same data by a SQLite server and by a PostgreSQL server, came out
  identical byte by byte (the twentieth differs by one second for a reason
  unrelated to the engine, recorded as F-413); an agent delivered a capture to
  the PostgreSQL server and it was stored with its events. The only accepted
  difference: on PostgreSQL an insert refused as a duplicate consumes an id of
  the sequence, so ids may skip; the custody chain links by digest.
- **`tools/copiar_sqlite_para_postgres.py`**: one-shot, repeatable copy of the
  server database from SQLite to PostgreSQL, to migrate a server or to have
  the same data on both engines. It reads a consistent copy of the SQLite file
  (the server may keep running), creates the schema with the server's own
  modules, keeps the original ids and moves each id sequence past the largest
  one, refuses a destination with data unless `--substituir` (which lists what
  it removes), and compares row count and SHA-256 of every table on both
  sides, exiting 0 only when all match. Measured on the lab server database:
  711 captures, 875 queue entries, 8 commands and 90824 events in 8 seconds,
  all tables identical.
- **`containers/server/docker-compose.yml`**: the server with a PostgreSQL 16
  container, reachable only on the compose network, password as a compose
  secret (`segredo/pg_password.txt`, the folder of mode 0700, in `.dockerignore`
  and `.gitignore`). The entrypoint (1.3) writes `storage.type: postgresql` on
  the first start and a `pgpass` file (0600) on every start; without
  `SI_POSTGRESQL_DSN` the image keeps SQLite. The image now carries
  `python3-psycopg2`.

- **Arguments of programs that ended before the capture read them.** The
  execve probe copies argv[1] to argv[4] (48 bytes each, "..." when there were
  more) through its own channel, so a short-lived `base64 -d | sh` or
  `useradd` shows its command line instead of only the binary name.
- **Which files were removed or renamed**, not only how many: folder and name
  of each one, read from the kernel dentry (layout guard for kernels before
  5.12; measured on 6.4).
- **File time changed, file emptied or cut, special file created.** New probes
  on `utimensat`, `truncate`/`ftruncate` and `mknod`/`mknodat`, with their own
  signals, badges and lines in the process detail (timestomp T1070.006, log
  wiped T1070.002). When the program acts through a descriptor (`touch`,
  `truncate`), the detail says which descriptor; the path is not read.
- TLS SNI measured in traffic to an outside host (`download.opensuse.org`), not
  only against the local test target.

- **Probe modes between captures, with escalation.** `daemon.probe_mode`
  chooses what the eBPF probes do outside the capture window:
  `captura` (nothing, and the report says so), `hibrido` (the default: the
  low frequency security events, such as program executed, kernel module,
  credential change, reading another process memory, memfd, mount, bind,
  kexec and file removed, become stored records with their own time and go
  through trigger rules) and `continuo` (everything, with disk I/O and opened
  files summed per process). The level is set inside the kernel, so a quiet
  probe sends nothing. A trigger rule hit (kernel module loaded, process that
  became root without sudo or a known service, reading another process memory,
  program executed from /tmp, /dev/shm or /var/tmp, account tool, kexec)
  starts a full capture at once; each new finding (Medium or above) of an
  escalation capture asks for the next one. Limits in `daemon.escalation`:
  minimum interval, chain length, chain window and capture duration; hitting
  the ceiling ends the chain and is recorded. Triggers during the test
  scenario are ignored. The records go to the timeline (`kernel.observed`), the
  report shows them with the escalation banner, the executive report says
  when a capture came from escalation, and the server alert carries the rule.
- Events dropped by the kernel because the buffer was full are counted and
  shown in the report.

- **Capture cadence managed from the Manager screen.** The Next / cadence
  column shows the cadence the agent reports and leads to a page that changes
  it, for one agent or for all: capture every N seconds (0 or 60 to 604800)
  and idle mode on or off. The change goes through the command queue like the
  other actions (POST from the panel, same-origin check, command log); the
  agent validates it again, writes `daemon.capture_every` and
  `daemon.idle_mode` to its own `config.yaml` (only those two lines, atomic
  replace, file mode kept, written only after the new text parses back to the
  requested values) and reloads. Without a known configuration file the
  request fails instead of applying only until the next restart.
- **Executive report** of each capture (`/executivo/<uuid>?capture=<id>`,
  button on the report bar): the host status in one sentence, the count by
  severity, the findings that call for action with what to do and what that
  action destroys, whether the host calls for memory acquisition before
  containment, the capture integrity, what was not measured and the test
  scenario warning. Print friendly. It reads the same prepared capture data as
  the technical report.
- **Interface language, Portuguese and English.** PT / EN switch in the menu
  (cookie `si_lang`), `?lang=` in the address, `general.language` in the
  configuration, or `Accept-Language`. Translated: the menu, the action
  notices, the error pages, the Manager column labels, the cadence page and
  the executive report. Text with no translation stays in Portuguese.
- **Detail on demand on the reduced report screen.** The detail of a process
  without a signal is fetched from the server (`/detalhe/<uuid>/<pid>`) when
  its row opens, so the screen no longer loads megabytes of routine detail. A
  failed fetch says so on screen. The downloaded file stays complete.

- **Report, Processes tab:** exact filter by badge, separate from the free
  text search, with a pill showing the active badge filter; each filter button
  shows how many processes carry that badge in this capture, and badges with
  none are dimmed; "Showing X of Y processes" next to the search box; the search
  waits 180 ms after typing; keyboard access (Tab, Enter, Space) to the
  report controls.
- **Report, Findings tab:** a fixed pill with the active severity or technique
  filter, and an explicit "no finding" line when the filter leaves nothing;
  structured evidence (paths, modules, memory regions) as small tables; for
  each finding that calls for action, what that action destroys (killing the
  process erases its memory, stopping a unit runs its ExecStop and may rotate
  logs, and so on); a notice when the indicators call for memory acquisition,
  with the process and the region.
- **Report, ATT&CK tab:** "ATT&CK (N techniques)" label, a link from each
  technique straight to the processes named by its findings, and the card
  border coloured by the highest severity among them.
- **Report:** a notice when a `chaos_maker` process was running during the
  capture, by process name only, so a lab report cannot pass for one from a
  host in use; the inventory opens collapsed, with a one-line summary.
- **Report on the server:** the same top menu as the server screens, with the
  capture context bar right below; a "detail of all processes" switch, with
  the screen showing by default only the detail of processes with a signal
  (the downloaded file is always complete).
- **History and comparison:** compare any two captures ("from" and "to");
  column headers on the comparison tables; a sticky header and grouping of
  consecutive identical captures in the agent history; a clear notice when
  more than 100 captures exist.
- **Manager:** rows can be pinned to the top and moved up or down (kept in the
  browser); the table refreshes itself every 30 s without reloading the page;
  each agent shows one sentence with what it is doing now or what happened
  last, above the command steps.
- **Test scenario duration from the server configuration:** `server.chaos_duration`
  (default 90 s) and `server.chaos_duration_per_agent`; the panel sends the value
  with the request. The legend of the scenario banner colours is on the banner
  tooltip and on the Scenarios screen.

- **The chain of custody is checked.** It was built and never verified. The
  server now checks every stored capture: its content against the recorded
  digest, its link to the previous capture of the same agent, and the
  continuity of the agent key. A new screen (history, "verify the chain")
  shows the whole series checked on demand, tombstones included, and the
  per-capture result. The signature is not checked, and the screen says why:
  the server holds only the agent key fingerprint, not its public key.
- **The copy of an acquired file has its own hash.** It is computed on the
  bytes written to the copy; if the file changed between the hash and the
  copy, the finding says the copy is not the hashed object.
- **The report states the host clock offset** when it is 1 s or more, and says
  when it was not measured.
- **Each capture records which collectors ran.** A collector that failed or
  did not run is listed above the findings, with the reason, because its
  missing findings do not mean nothing was found.
- **New persistence checks:** `sudoers`, `sudoers.d` and `doas.conf` (a rule
  running a program from a world-writable directory, passwordless rules with
  no command restriction), and the shell startup files of every account plus
  `/etc/bashrc` and zsh.

- **systemd unit for the server role** (`sys-inspector-server.service`), in
  the `server` subpackage, with `rcsys-inspector-server`.
- The self-signed certificate carries `127.0.0.1` as an IP address SAN.
- ATT&CK catalogue entry `T1070.004` (File Deletion), already cited by the
  deleted-binary explanation; a test now requires a catalogue entry for every
  technique cited anywhere in `src/`.

- The capture records the eBPF probe outcome next to the other collectors: a
  probe set that failed to load no longer looks like a quiet host.

- **Routing table, ARP cache and promiscuous interfaces** in the network
  inventory, read from `/proc` and `/sys` without subprocesses (RFC 3227
  volatile data). The report shows the route and neighbour counts, says "nao
  capturado" when a source could not be read, and warns about interfaces in
  promiscuous mode. ATT&CK catalogue entry `T1040` (Network Sniffing).

- **Effective privilege and risky environment per process.** Each process
  records its effective capabilities, `NoNewPrivs` and `Seccomp`, and only the
  environment variables of a closed list (`LD_PRELOAD`, `LD_LIBRARY_PATH`,
  `LD_AUDIT`, `PYTHONPATH`, `PROMPT_COMMAND`, `BASH_ENV`, `HISTFILE`,
  `HISTSIZE`); any other variable, secrets included, is never read into the
  capture. Findings: a non-root process with a root-equivalent capability
  (High; Low when only network capabilities), and `LD_PRELOAD` or `LD_AUDIT` in
  a process environment (Medium). Shown in the process details of the report;
  ATT&CK catalogue entry `T1548`.
- Every IPv4 and IPv6 address of each interface is recorded (the report shows
  the first IPv4 and the others as a count with the list on hover).

- **Local accounts and kernel hardening posture.** Findings for an
  additional UID 0 account, an unlocked system account with an interactive
  shell, and an empty password in `/etc/shadow` (only the account state is
  read, never the hash). The kernel posture (hardening sysctls, Lockdown mode,
  active LSMs, FIPS, boot command line) is recorded as an inventory finding,
  and disabled address space randomization is a Medium finding. ATT&CK entries
  `T1136.001`, `T1078.003` and `T1562.001`.

- The process details show the namespaces in which the process differs from
  PID 1 (inventory only: services with `PrivateTmp` and containers differ by
  design).

- **Test scenario flow on screen.** A run of the test scenario is shown on
  the dashboard (top banner and the host row) and on the host report: waiting
  for the agent, setting up, ACTIVE with elapsed and remaining time and the
  end time, or finished, with a link to the report of the capture the run
  produced. New "Cenarios" screen lists every run. The scenario capture
  records the host process list and a summary of the run log, and its report
  opens with the detection check: each artifact detected, not generated (with
  the reason) or generated and NOT detected.
- The scenario button runs everything, the demo kernel rootkit included; on
  the lab gateway the network degradation goes to the loopback interface
  instead of disabling the network and firewall modules. The skull button on
  the dashboard is now clearly visible.

- The report shows the custody record of the whole capture (digest, link to
  the previous capture, agent key fingerprint, identity event and what the
  server checked at ingestion), expanded and highlighted when there is a
  problem or a newly created key.
- Finding for a credential file (`/etc/shadow`, `/etc/gshadow`, `opasswd`)
  opened during the capture by a program that is not an authentication or
  account tool (ATT&CK `T1003.008`).

- **Server container image** (`containers/server/`): openSUSE Leap 15.6, the
  server role only (no eBPF), unprivileged user, volumes for configuration
  and database, HTTPS on port 8443. On the first start the entrypoint writes
  the configuration with a random ingestion token.
- Physical and virtual interfaces in promiscuous mode are reported apart: a
  container bridge end (veth) is promiscuous by design and no longer raises
  the warning.

### Changed

- **Interface (UX-037 and later).** Screens about one host (Compliance,
  history, custody and the others under `/<screen>/<uuid>`) show the host
  (name, IP, system) under the header, with a link to its report, and in the
  browser tab, instead of repeating the screen title. The memory acquisition
  notice is collapsible, born collapsed with more than 3 reasons, and says what
  to do: copy the memory of the listed processes before isolating, killing or
  rebooting, with a note that a writable and executable region can be normal in
  programs that compile at run time (browsers, Java, Node.js). "Prioridade
  (clique para filtrar)" sits above the severity chips. Hosts: lower title band,
  "Etiquetas do host" block with readable label button. The calendar legend is
  above the grid. The Health screen is in three blocks: cards in words, last
  contact per host in columns (local time, UTC, age) and the technical metrics
  collapsed. The timeline severity filter includes Info. The request outcome
  says "nao executada" instead of the internal state name.

- **Interface (UX-033 to UX-036).** One shared stylesheet and one top bar,
  full width and sticky, the same on every screen. Hosts: sticky table header,
  severity named as in the filter (Critica, Alta, Media, Baixa), distro badge
  above the UUID, IP and last seen at 12 px, collapsed rows of 28 px, dark
  label selects and a notice when no host has labels. Host report: the
  namespaces compared and, on PID 1, their identifiers; help on Capabilities;
  the finding target on the first line of the card; ATT&CK link on the first
  line and a legend above the matrix. Timeline: sticky filter bar (host,
  severity, search), 50 rows per page, the host on each sequence card, and
  cards and rows open the capture. Calendar of all hosts: one collapsed block
  per host with the number of captures, worst severity and the latest capture.
- **Telegram alerts in English**, identical titles grouped as "Nx title"; a
  title without translation stays in the language of the detector.
- **SIEM sending moved to a background queue**, so a slow SIEM no longer holds
  the ingestion.

- **One database layer (`src/core/sqldb.py`), first part of the PostgreSQL
  work.** Six modules (`database`, `ingest`, `commands`, `events`, `executed`,
  `retention`) opened SQLite each on its own and used constructions only
  SQLite knows. They now open the connection and ask for anything engine
  specific through the layer: connection with rows by name, WAL preparation,
  DDL types, id of the inserted row, column check, database size, compaction
  and the exception classes. `INSERT OR IGNORE` and `INSERT OR REPLACE` became
  `ON CONFLICT`, a form both engines accept. Behavior is the same: the nine
  behavior tests of the new suite also pass on the previous commit. Two
  deliberate changes: a missing column is checked before the `ALTER`, so any
  other error (read-only database, full disk) is logged instead of being taken
  as "column already exists"; and a `postgresql://` destination is refused
  with a clear message, without the password, before any folder or file is
  created. The PostgreSQL engine itself comes in the second part.

- **Network bytes, retransmissions and drops count the capture window**, not
  the time since the agent started: the kernel counters are zeroed when each
  window opens. Before, they never were, and the maps also filled with
  processes long gone.

- Disk reads and writes are summed per process inside the kernel instead of
  one event per operation, which competed with the security events.
- Outside the capture window, the processes the agent itself starts are not
  reported. Measured on the lab host: the collectors' `lsattr` calls right
  after the window filled the 5000 record ceiling and made the kernel drop
  about 9 thousand events in 73 s; with the filter, 276 records and no loss.
- The agent unloads the probes when it shuts down.

- Server help bubbles (`?`) open by click, Enter or Space, close with the
  close mark or Esc, like the report legends; hover alone served neither the
  keyboard nor touch.
- Error pages (400, 403, 404, 405 and the login prompt) come inside the frame
  of the screens, with the menu, instead of a line of plain text.
- Text colours of the screens and of the report reach at least 4.5:1 over the
  page background (WCAG 2.2 AA): the greys `#555`, `#666` and `#777` gave 2.2,
  2.9 and 3.7 to 1.
- Manager action icons use the same size, spacing, opacity and hover scale as
  the filter bar of the Processes tab, with a visible keyboard focus.

- **Processes tab alerts show the signal names** instead of the raw bit field
  ("Info 4194304"): up to two names and "+N", in a smaller font; the number
  stays in the tooltip and in the hidden searchable text.
- Process detail: signals that fired come first with their explanation, the
  others (nothing found, not measured) stay on screen inside a collapsed block
  with the count; system-directory libraries and anonymous sockets and pipes
  are collapsed the same way, and a fixed "close detail" button was added.
- The sort icons for memory and network no longer repeat the badge icons of
  memory access and DNS query.
- The command log screen is named "Command log" in the menu.
- The scenario button in the Manager: orange outline without a solid fill, so
  the symbol is readable.
- The agent default scenario duration, used only when the request carries
  none, is 90 s (was 300 s).
- Column resizing listens to the document only while a column is dragged.

- **The Timeline list groups the same event repeated on every capture.** One
  hour of one host had 3,140 events, 1,367 of them the same finding raised again
  by each of 81 captures. The repeated event (same type, host, subject,
  severity and PID) now takes one row at its first occurrence, with "seen N
  times, from ... to ...", which opens to list the times and the capture each
  one came from.

- **The CI runs on current GitHub actions** (`checkout` and `setup-python` v7,
  on Node.js 24), replacing v3, which ran on the Node.js 20 being retired.

- **Recent modification raises persistence findings again.** Every
  persistence collector starts from Info, and the 24h rule only raised Low, so
  "recently modified" findings for systemd units, cron, startup scripts, module
  autoload, PAM, `authorized_keys`, sudoers and shell files were never emitted
  since August. Info now rises to Medium. Expect these findings after package
  updates or configuration changes made in the last 24 hours.
- A running binary replaced on disk is reported when the old file shows as
  `(deleted)` and a new file exists at the same path. When the new file
  belongs to a package and matches it, the finding is Low and says the process
  needs a restart after the package update.
- The server reads the TLS pair from `server.ssl_cert`/`ssl_key` and falls back
  to `network.ssl_cert`/`ssl_key`, both documented in `config.yaml`; the error
  message no longer says it serves plain HTTP.
- The agent reloads `idle_mode` and `capture_every` with the rest of the
  configuration.
- The custody screen is green only when there is something to check and all of
  it checks; with no records, or with captures lacking custody, it says so in
  yellow. Rows without an ingestion check say "nao conferida" instead of
  "nada encontrado", and the table says when it shows only the latest 300.
- The report clock line says when the clock was measured and is within margin.
- A tombstone on the server counts as received when the agent asks which
  captures are stored, so the agent releases its local copy of a capture the
  server's retention already cleaned.

- eBPF: disk I/O latency is tracked per thread instead of per process, and the
  write return probe ignores the agent itself, like the other probes. The
  empty `fsnotify` kprobe, attached to a very high frequency path and doing
  nothing, was removed. The SNI scratch buffer is zeroed before each read.
- The probe loader raises when the `FILTER_PID` marker is not found exactly
  once (the agent would otherwise trace itself silently) instead of calling
  `sys.exit` from inside a library.
- The engine waits for the polling thread outside its lock, the main event
  callback runs under the same lock as the DNS and SNI channels, and CPU
  percentages use the measured window instead of a fixed 30 seconds.
- Tool presence checks use `shutil.which` instead of a shell per tool.
- A finding whose target is a running executable is linked to that process.
- Empty states on the server screens: commands not yet delivered, without an
  outcome yet, without the requester, and agents without reported
  capabilities say so instead of showing a bare dash.

- Network connection events are dated at the capture in which they were seen,
  not at the process start (a service started days earlier placed its
  connections days back in the timeline).
- The capture comparison identifies a process by PID and start time; a process
  that rewrites its own command line now shows as changed instead of one that
  disappeared and another that appeared.
- Host name resolution in the inventory has a 3-second limit per lookup.
- Physical network errors include transmit errors, FIFO and carrier, not only
  receive errors; the CPU model is read on ARM, POWER and s390x too.

- No periodic capture runs while a test scenario is up (it would record the
  planted artifacts as a normal capture); after the scenario ends, the
  cadence counts from its end. The scenario banner says when the round's only
  capture was taken.

### Fixed

- **Text contrast (WCAG 2.2 AA) on every screen.** The calendar used grey
  text below 4.5:1 over the dark background, and the server tables used
  `#888` (4.3:1 over the table background); the check now covers every
  module and measures each color against the background of its own rule.
- **SCAP content file of Rocky Linux and Amazon Linux.** The agent looked for
  `ssg-rocky9-ds.xml` and `ssg-amzn-ds.xml`; the packages ship
  `ssg-rl9-ds.xml` and `ssg-al2023-ds.xml`, now tried first. The missing
  `oscap` reason named the SUSE package on every distribution.
- **Sort arrows on the Hosts screen** showed "B2" and "BC": the CSS escape
  lost its backslash in the Python string.
- **Smaller fixes from the audit.** Namespace fields survive the server
  rebuild of the process tree; the SIEM dropped events metric is emitted; a
  tar member with negative size is refused; the final file mode is set through
  the open descriptor; the count of refused token attempts runs under a lock;
  host logs from older agents are masked again on the server; "ol" matches
  Oracle Linux only as a whole word; braces in a hostname no longer reach the
  page placeholders; the profile filter uses the same limit as the request;
  the round number is sanitised inside the script name; the "sent" request
  state has its own colour.

- **A zombie process showed its reason twice in "Security Forensics".** The
  process tree is aggregated twice per capture (engine and agent), and the
  reason was appended without checking. Each reason in that block now also
  shows its explanation below it, the same text of the badge.
- **The explanation of each probe signal is back for the signals that did
  not fire.** In the "Probe Signals" block, the signals without a hit (the
  collapsed "other signals" block) showed only the name and "nothing found";
  the explanation was only in the mouse tooltip. It is now a visible line
  below the value, and the tooltip stays. The collapsed blocks stay collapsed
  by default.
- **Batch reading and batch insert on PostgreSQL keep the original error.** A
  failure while cleaning up (closing the cursor, rolling back) no longer
  replaces the error of the read or the insert, and the connection returns to
  autocommit even when the server-side cursor cannot be created.

- **Findings of the seventh audit round on the PostgreSQL work**, all with a
  test that fails on the previous commit:
  - `--decrypt-snapshot` read `storage.sqlite_path` with its own `sqlite3`
    connection, never closed; with `storage.type: postgresql` it answered "not
    found" for every capture. It now reads through the database manager of the
    server.
  - The compose instructions made the database password file readable by every
    account of the host. The file now lives in `segredo/`, a folder of mode
    0700; the file stays 0644 because the container users read it through the
    bind mount. Measured with podman as root: another host account gets
    "Permission denied", the uids of `postgres` and `siserver` read it.
  - The copy tool and its check loaded whole tables in memory. Rows now go in
    batches of 500, with a server-side cursor on PostgreSQL.
  - A password given as `?password=` in the address appeared in logs and error
    messages, and an `@` in the query string broke the masking. The address is
    now parsed, and every password in it, as written and decoded, is hidden.
  - A failure while cleaning up a savepoint or closing a broken connection
    replaced the original error; result-less cursors are now closed at once.
  - The copy tool created the schema before refusing a destination that already
    had data, and checked only the tables of the source.
  - The `pgpass` line did not escape `:` and the backslash and used wildcards; it
    now carries the host, port, database and user of the address. The address
    is refused when it carries a password, its own `passfile=`, a quote, a
    backslash or a line break. The SQL translation no longer touches `?`, types
    or `CURRENT_TIMESTAMP` inside literals and comments.
  - The compose health check now uses TCP (`pg_isready -h 127.0.0.1`), and the
    entrypoint warns when the volume keeps a configuration with another storage.
- **Last contact time could show one second before the stored value.** The
  dashboard converted the stored UTC text with `now() - utcnow()`, two clock
  reads in a row; the microseconds between them could move the result to the
  previous second, and the UTC stamp shown differed from the stored one. The
  text now becomes an epoch by exact arithmetic, with no clock read.

- **DNS and TLS SNI captured nothing on kernels before 5.5.** The probes told
  a direct buffer from an `iovec` vector by trying to read it as user memory;
  before 5.5 that read also reads kernel memory, so the vector was taken as the
  packet and dropped. Before 6.0, where the direct buffer (`ITER_UBUF`) does not
  exist, the probes now go straight to the vector. Measured on openSUSE Leap
  15.3 (kernel 5.3.18): the SNI of a `curl` to an outside host and the DNS
  queries of `nscd` now come out; on 6.4 nothing changed. The whole program was
  also loaded on 5.3.18 for the first time: the probes load, the user and
  kernel memory reads with version guard work, and the name of the removed and
  renamed file comes out with the `vfs_unlink` layout before 5.12.

- Outside the capture window, disk reads and writes and the network counters
  kept being summed in the kernel maps in the capture and hybrid modes; a full
  map then refused new processes inside the window. Measured on the lab host:
  after 8 MB of disk and a download outside the window, the maps stay empty.
- The probes called `bpf_probe_read_user` and, in the DNS and SNI probes,
  `bpf_probe_read_kernel` directly; both only exist from kernel 5.5 on, so the
  program did not load on older kernels. Every read of user and kernel memory
  now goes through a version guard, and the large `memset` of the execve
  arguments is gone. The disk read start map is also zeroed when each window
  opens, so a read whose thread died midway no longer stays there.
- The escalation state is changed under a lock (the trigger arrives on the
  probe reading thread); DNS and SNI no longer touch the process tree outside
  the window (in the continuous mode they become records).
- Lost events are counted on all four probe channels, under the lock; DNS and
  SNI check the probe level before copying the packet; the continuous mode
  caps the processes it sums; the capture window always closes, even after an
  error while waiting.
- Arguments that arrive after the execve go through the command line
  heuristics (a short-lived `curl ...` kept its network tool badge), the
  heuristics add each weight once, the arguments of records outside the
  window show in the report and the timeline, and an empty `argv[1]` no
  longer drops the other arguments.
- The cadence written by the Manager is always reloaded, even within the same
  second as the previous reload; `server.allowed_agents` written as text is
  read as the list instead of allowing every agent.
- The PT / EN switch works when the address carries `?lang=`; the close mark of
  the help bubbles and the pin and move controls of the Manager answer Enter
  and Space; the Manager refresh sends one request at a time and stops on 401;
  `/executivo/` and `/cadencia/` refuse an extra path segment.

- **Every kprobe fired twice.** BCC attaches by itself any function named
  `kprobe__...` or `kretprobe__...`, and the engine attached the same ones
  again; both stayed active. Disk reads and writes, removed and renamed files,
  outgoing connections, credential changes, DNS and SNI were counted twice
  (measured on the lab host: one `rm` counted two removals, `cat` of a 4 MB
  file summed 8.4 MB; a minimal probe outside the project counted 1 and 4.2 MB).
  The probe functions now have their own prefix and only the explicit attach
  counts, so an optional probe on a missing kernel symbol no longer brings the
  whole load down.
- A DNS name with a byte outside printable ASCII is refused instead of
  appearing in the report as a domain with a replacement character.

- After an action on the Manager or on the queue, the browser came back to
  `/?aviso=...` or `/queue?aviso=...` and got 404: the router compared the
  whole path, query included. The screens now open with the notice.
- A unit with an option that takes an argument at the end of the command
  (`sh -c "env -u"`) raised `IndexError` in the unit analysis.
- Report screen: expanding a branch updates "Exibindo X de Y"; closing the
  badge filter pill keeps the text typed in the search box; filtering the
  findings by technique clears the severity chip marked before; the badge
  counts are computed in one pass over the rows; the radioactive icon of the
  ALERTS column is no longer shrunk by the style of the detail label; the
  evidence table no longer splits its columns evenly; printing opens the
  collapsed blocks (probe signals, libraries, descriptors) and closes them
  again afterwards.
- With the reduced view, a parent that shows the alert of a child keeps its
  detail on screen.

- **Processes tab filter, sort and reset worked against each other.** Sorting
  while a filter was on showed every row again; clearing the filter after a sort
  brought back a collapsed tree in the sorted order; resetting left the "no
  process matches" notice on screen. The view is now computed from the whole
  state (search, badge, sort) on every change.
- Print and "Save PDF" released the fixed heights of the disk topology, the
  library lists and the finding evidence, which were cut in the PDF; orphan CSS
  declarations and a duplicated rule were removed, and the `t-unsafe` and
  disabled expander styles that the report used were added.

- **The capture count cap deleted rows and broke the chain of custody.**
  Above `max_snapshots`, each new capture deleted the oldest rows of that
  host, with their digests: in the lab every agent had exactly 200 rows and
  the older ids were gone. The cap now replaces only the content with a
  tombstone; the row, digest and link stay. On the server the cap is off and
  the retention policy (age, size, per-agent quota) is the only limit.

- **The retention policy never purged anything.** It wrote `NULL` into a
  `NOT NULL` column and failed with `IntegrityError` on every run. Retention,
  the count cap and the agent's local purge now share one tombstone marker,
  and every query that tells content from tombstone uses the same condition
  (the agent's purge loop no longer stalls on already purged rows).

- **A capture that failed to be stored was marked as stored and discarded.**
  The queue took the `None` returned by a failed insert as success and
  dropped the payload. The entry now stays as failed, with its payload.

- **A tampered `%config` file was reported as intact.** `rpm -V` prints a
  type letter (`c`, `d`, `g`, `l`, `r`) before the path, and the parser read
  it as part of the file name. A file missing from disk is now reported too.

- **An unverified packaged file was described as matching its package.** On
  hosts without rpm verification (Debian, Ubuntu) a Critical finding became
  Low with that claim. It now keeps its severity and says integrity could
  not be verified. The package verification is also reset on every capture,
  so a file tampered after the first one is no longer reported as intact.

- **The Telegram and webhook alert never fired.** The server looked for a
  list the agent never sends. The alert now goes out when the capture is
  stored, from its decrypted findings.

- **The systemd unit called a mode removed in 1.1.0** (`local-live`) and the
  service failed to start. It now runs the agent (`--mode daemon`). The
  process also stops cleanly on `SIGTERM` and no longer exits with 0 after a
  fatal error.

- **Correlation read the signal bit field as a number.** The rule for
  persistence after suspicious activity treated `score >= 70` as severity:
  zombie and credential change counted as grave, a deleted running binary did
  not. It now reads the signals by bit (High or above).

- **Correlation crossed hosts and missed long commands.** Persistence on one
  host matched activity on another; the active channel rule added up starts
  from different hosts and never matched a command longer than 200
  characters with its own connection; the multi-host rule read the finding
  title as a path; repeated conclusions from different hosts or targets were
  merged into one card. Interpreters are now matched by exact name (`sh` no
  longer matches `shred` or `shutdown`).

- **A host stopped for a month got no gap mark.** The captures screen loaded
  only the month, so its first capture had no previous one. It now takes the
  last captures before the month as context.

- **A packaged systemd unit was reported as running from an unsafe path**
  because it mentioned `/dev/shm` (the openSUSE `klog.service` only reads a
  file there). Only what a unit executes now counts.

- **Removed the unused `src/storage` layer**, which held two retention
  routines that deleted whole rows.

- **Small collector and core fixes.** Process age reset its day count every
  month; a process killed by a signal showed exit code 0 (now the negative
  signal number); the chain check accepted records without a digest; an
  unreadable `/proc` made the hidden process check accuse every PID, and the
  scan stopped at 65536 even with a larger `pid_max`; a failed event count was
  shown as "0 events"; the Timeline calendar said "no capture" on days with
  no event (it now says "no event").

- **Every capture in idle mode was marked as a gap.** The typical interval was
  the median of the whole loaded period, stuck at the ~35-second cadence of the
  day before; at one capture every 300 seconds, each one exceeded it. The
  typical interval is now the recent one, so only the first captures after a
  cadence change are marked.

- **Every capture was "off the usual" for a day after the host's state
  changed.** The 24-hour reference counted captures, and hundreds of
  ~35-second captures of the old state outvoted a few 300-second ones of the
  new. The reference is now the host's latest twelve captures within 24 hours,
  and test scenario captures, abnormal on purpose, no longer enter it.

- **The hour strip cut the first letter.** A narrow Critical segment shrank
  until "C1" was unreadable; each segment now keeps at least its own label.

- **The test scenario left empty directories in the host's `/tmp`.** Its
  `pivot_root` loop created one with `mktemp -d` every 6 seconds and never
  removed it, about 50 per 300-second run. The mount point now lives in the
  scenario's own directory and is removed on every pass.
- A user's `.bashrc`, `.profile` and other shell startup files were reported
  as High for "hidden name" on every account.
- A capture declaring the start of a chain while the server already holds
  earlier captures of that agent passed the ingestion check as "primeira
  captura"; it is now a chain restart with a problem recorded.
- A capture the server holds the key for but cannot decrypt was recorded as
  "sem a chave do analista"; it is now "falha ao decifrar" with a problem.
- The custody series check missed a key change hidden behind a record without
  fingerprint.
- `doas` rules with options before `nopass` (`permit keepenv nopass user`) were
  not recognised; a sudoers file that could not be read was counted as read.
- The unit check missed `sh -ec`, `/usr/bin/env` and similar launchers,
  `source`, `.` and `eval`, and continuation lines.
- Command results: only a delivered command (or one expired without return)
  is closed, a refused result answers 409 instead of 200, and a finished
  command is no longer overwritten.
- `/timeline?min=abc` answered 500.
- `--interval` raised KeyError (the `snapshot` section no longer exists); the
  argument parser described itself as "v0.80 Agent".
- The package verification left a zombie process after a timeout.
- A memory finding raised IndexError for a command line made only of spaces.
- Hidden process scan: after PID wraparound the range shrank to 65536 and
  skipped live high PIDs; thread count divergence is now confirmed in two
  rounds, like hidden PIDs.
- Acquisition: a hash of an object of unknown size that stopped at the ceiling
  was labelled "whole object" (now "prefix"); the budget counts the bytes
  actually copied; an invalid PID no longer raises inside the error handler.
- The capture calendar read the whole history to pick a few previous captures;
  it now reads them by id.
- The configuration loader shared dicts with the defaults, and a YAML root that
  is not a mapping failed far from the cause.
- eBPF `bind` read the user `sockaddr` with the kernel read helper, so on
  current kernels every listening socket arrived without family, port or
  address; `inet_csk_accept` reported every accepted connection as IPv4;
  `kfree_skb` ignored read failures and parsed non-IPv4 headers as IPv4.
- The help buttons of the Findings and ATT&CK tabs did nothing (old hover
  markup after the switch to click).
- "View process" did not open the PID 1 branch for orphans adopted by it, and
  expanded the ancestors of the first related PID only.
- Printing the report cut it at the window height; the storage print button
  failed silently when the browser blocked the window.
- Subprocesses without timeout (`rpm -qf`, inventory commands) and killed
  without being reaped (`lsattr`, `chronyc`).
- Sorting findings with no title raised TypeError; a zero DNS or SNI length
  read the whole buffer; the custody record took two clock readings.
- The agents table created the capabilities column with `ALTER TABLE` on every
  read and write; it is now part of the schema setup.
- The MD5 and file times of a running binary replaced on disk were those of
  the new file; the hash now comes from the running image
  (`/proc/<pid>/exe`) and the path metadata is not attributed to it.
- A fanotify inspector was reported as blocking whenever any init flag was
  set, including `FAN_CLOEXEC` and `FAN_NONBLOCK`; only the content classes
  block.
- Points added late (immutable file on PID 1, zombie child) did not reach the
  subtree badge.
- A persistence `mtime` that is not a number no longer breaks event creation;
  a timestamp or clock offset of `None` no longer breaks timeline ordering.
- Rootkit layer S2 looked for each loaded module by walking the whole
  `/lib/modules` tree again and compared file names without normalising
  hyphens, so `snd_hda_intel` never matched `snd-hda-intel.ko`; the tree is now
  indexed once per capture.
- The agent logs the class and message of the first delivery failure in a
  series (certificate refused, port closed, wrong token and server down all
  produced the same line).
- An agent installed on the server host showed 127.0.0.1 in the fleet; it now
  reports the first non-loopback interface address.
- The SUDO badge lit for any command line containing "sudo" (sudoers,
  pseudo); it now looks at the program name.
- The legacy `/upload` ingestion route was removed.
- RPM build failed: the server `rc` link was created before its directory.
- The test scenario left the network delay and loss on the loopback interface
  of the lab gateway; a second run in a row failed to load the demo rootkit.
- Zero severity counters on the dashboard were painted as non-zero.
- The scenario banner crashed the dashboard and the report when a round had no
  delivery time; a failed round was linked to the next round's capture.
- `/etc/shadow` and `/etc/passwd` were read up to 64 KiB, so a cut line became
  a false "empty password" (High) and later accounts were missed; an empty
  password field in `/etc/passwd` itself is now reported.
- eBPF engine: a probe load error before compilation stopped the agent start,
  the polling thread ran without probes, and CPU used the wall clock.
- eBPF probes: guards for kernels older than 5.2 and without IPv6; the packet
  drop probe checks the headers and reads only the ports.
- A capture custody record without ingestion check was shown green.
- Credential file access is judged by the real executable and the agent's own
  PID (argv[0] and command line could be forged); CAP_SETUID and
  CAP_DAC_READ_SEARCH are high-impact capabilities.
- Routes on big-endian hosts and point-to-point interface addresses.

## [1.4.1] - 2026-10-10

Wording and hygiene left out of 1.4.0. No change to capture, storage or
transport.

### Changed

- **"Encaminhamento a bancada" is now "Encaminhamento para analise"**
  (referral for analysis), the block in every finding that says what the tool
  does not conclude and who does. "Bancada" (bench) left every other screen
  text and the Portuguese documentation too.

- **An empty field always says what it is.** 1.4.0 removed the em dash used as
  a separator, but kept it alone as the value of an empty field. It is now
  gone from every screen: the "looked and found nothing" state of the report
  reads "nada encontrado" (nothing found), and other empty cells say what
  happened in their context: "sem captura" (no capture) for an hour or day
  without captures, "sem evento" for a Timeline hour without events, "nao
  medido" for a delay that could not be measured, "nenhuma" for a capture
  without marks, plus "sem data", "sem FQDN", "nao informado" and "sem
  resultado" in the Manager screens. The em dash also left the titles and
  running text of the documentation.

- **New interface screenshots** in `docs/Capturas`, replacing the August set,
  which still showed Frota and Laudo. They are embedded in the interface
  guides and the README.

### Fixed

- **The Capabilities screen showed `&mdash;` literally** for a host that did
  not report its operating system: the placeholder was escaped as text.

- **The test suite no longer fills `/tmp`.** Each run left about 430
  temporary directories behind; the suite now keeps its temporary files in
  one session directory, removed at the end when the run passes.

### Removed

- `run_local.live.bash` and `run_snapshot.bash`, which called the `local-live`
  and `snapshot` modes removed in 1.1.0 and failed when run.
- The author's personal git helper, a notes file and local test round logs,
  which were tracked by mistake.

## [1.4.0] - 2026-10-10

Four defects, all found **on the bench** while bringing the lab up for 1.3.0,
none by reading code. Three of them were inside the fix for the signing key
that disappeared on redeploy, which already had tests, review and a green CI.
The rest of this release came from evaluating it on a three-agent
lab: what the screen showed, measured against what the hosts were doing.

### Changed

- **Interface vocabulary.** "Fleet" (Frota) is now **Hosts** and "Laudo" is
  now **Relatorio** (report): a laudo is the document an examiner signs, not
  what the tool produces. Capture and collection are now distinct terms: the
  agent **captures** data from the host, the server **collects** what the
  agent captured. Texts about the agent side that said "coleta" now say
  "captura", including the empty-field state, now "nao capturado". The
  Portuguese interface guide was renamed to
  `docs/pt-BR/interface-do-relatorio.md`. Code identifiers were kept.

### Added

- **Two calendars, for all hosts and for each host.** The Timeline button now
  opens a month calendar of findings and discoveries: distinct findings per day
  by severity, the new ones, and the other events; clicking a day opens the
  existing event list for that day. A new Captures / Collections button opens
  the calendar of captures, with the same colours, marks for captures that
  changed, departed from the host's usual count or followed a gap, a 24-hour
  strip inside each day, and identical consecutive captures collapsed into one
  line. Both buttons also exist inside every host, filtered to it.
- **The calendars explain themselves.** Day cells say "22 changed" instead of a
  bare code, every strip piece has a tooltip in words, the "?" help bubble of the
  other screens explains the reading, and the Marks column says what changed,
  the host's usual value and the gap length. Buttons share the Manager's look,
  including in the report bar, where they rendered as underlined links. The
  "changed" and "off the usual" marks, and the grouping, only consider Medium or
  above: counting Low findings, which oscillate with normal activity, flagged 99
  of ~150 captures in a day.
- **The day's event list has the 24-hour strip too,** with the distinct findings
  of each hour; clicking an hour narrows the list. The "off the usual" mark now
  compares with the host's last 24 hours instead of the whole month: clean
  captures right after removing planted artifacts were flagged because the
  month was still dominated by the previous state.
- **Inside a host's day, the event list no longer falls back to all hosts.**
  Type filters kept the window but dropped the day, and "see all" removed host
  and day at once. Filters now keep the day or capture, each filter has its own
  way out, the title says host and range, and the 1500-event cap is announced.
- **The sequence reading groups a conclusion repeated on every capture** into
  one card that says how many times it was seen.
- **The navigation bar says what kind of capture is on screen.** Complete,
  test scenario (highlighted) or idle, and each arrow says what kind of capture
  it leads to before the click. A capture stored before the type was recorded
  says so, instead of being presumed complete.
- **A capture taken while the test scenario is running is marked as such,
  whatever started it.** Before, only the capture triggered by the scenario
  command was marked: measured on the bench, 1 of the 7 captures taken with the
  scenario alive. The agent now marks a capture when it observes the scenario
  script in the captured process tree, including a scenario that started
  during the capture window and that the tree only knew as `/bin/bash` with the
  script open.

### Fixed

- **Key inheritance failed precisely on the well-configured agent.** The path
  to inherit the old key from was derived from `private_key_path`, which is the
  **analyst's** key. A correct agent does not have it: it receives only the
  public half, because it must encrypt and must not be able to decrypt. On
  those hosts the path became `"."`, relative to the process working directory,
  the inheritance found nothing and the agent generated a new key. The defect
  the fix exists to prevent would have survived inside the fix itself, and only
  on the best-configured agents. It now looks in three places, ending at the
  public key, which every agent has by definition.

- **Declaring half the key pair regenerated the other half over it.** With only
  `agent_private_key_path` set, the private half came from the declared
  directory and the public half from the database directory. The pair ended up
  split, the code concluded it was incomplete, and generated a new identity
  **over the one the operator had declared**. Declaring either half now fixes
  the directory for both.

- **The correct agent configuration was refused at startup**, with
  `Failed to provision cryptographic keys: 'private_key_path'`. The
  provisioning routine already handled this properly, only generating a pair
  when the **public** key is missing, but `main.py` read the private path with
  a direct dictionary access and raised before reaching it. In practice every
  agent was forced to declare a path for the key it must not have. The
  analyst's private key is now optional at startup, and the decryption utility
  explains the absence instead of raising.

- **Dragging a column divider made the table jump.** Found evaluating 1.3.1
  on the bench. The table fills its box and the browser spreads the spare
  width across the columns, so the drag started from the drawn width, wrote
  it to the column variable and the table redistributed again: one pixel of
  drag moved the column from 610px to 662px, leaving the handle 51px away
  from the cursor. Clicking now freezes every column at its drawn width,
  measured before any is written, and shrinking a column hands the
  difference to the last one only when the table would no longer fill the
  box. Same code for the report and the Manager; the drag follows the
  cursor pixel for pixel in both.

- **The SSH badge lit up without an SSH session, and the process detail
  contradicted it.** The same rule lived in three places: the badge matched the
  substring `ssh` anywhere in the command line, the detail matched `sshd`. An
  `ssh-agent` lit the badge while the detail said SSH: No, and a login-alert
  `curl` that merely mentioned sshd in its message would have lit it too. One
  rule now, built from command lines measured on the bench: an sshd session
  process (not the listener) or an outbound `ssh` client.

- **Host processes on a machine with Docker or Podman were reported as
  containers.** Detection matched the substring `docker` in the cgroup: the
  host's own `dockerd` and `containerd` (`docker.service`) became a container
  with id `service`. Measuring it found a second case: Podman's `conmon`, which
  runs on the host, became a container with id `conmon2026ed`. Docker and
  Podman are now matched by the container id format. This badge is the entry
  point for container-escape analysis, and marking the host as a container
  erases the boundary that analysis needs. Kubernetes detection is unchanged
  for lack of a real sample on the bench.

- **Agent and server announced an old, hard-coded version.** The agent logged
  `Universal Collector (v0.80)` and every server start warned that the server
  mode was "being refactored for v0.80", untrue since 1.1.0. Both now read the
  single version source, and a test guards every log message.

- **The test suite left fake scenario logs in the host's `/tmp`,** with the
  same name pattern as real scenario logs. Tests now write to their own
  directory.

- **The tainted-kernel finding named no module.** It read only the global
  taint number and told the analyst to find the modules by hand. It now lists
  the loaded modules carrying the taint, each with when it was loaded (at boot
  or how long after), the .ko file actually loaded (checked against memory by
  srcversion, and said so when the file on disk differs), its sha256, the
  owning package (or that none owns it) and the signer. When the kernel is
  tainted and no loaded module carries it, the finding says the culprit came
  and went, and points to the kernel log. Captures made before this say the
  module list was not captured, instead of looking like "no module".

- **Finding evidence was shown as raw Python** (`[{'bit': 12, ...}]`); lists
  now show one item per line and mappings as "key: value".

- **Text no longer uses the em dash as a separator,** and the report shows a
  single capture time (the corner showed when the inventory started, the bar
  the custody time). The Manager button in the report bar matches the others.

- **Every capture was flagged as an alert.** Any signal set the flag, including
  Info and Low ones that every active host raises all the time (DNS, sshd
  credential changes, renamed files, ephemeral listeners). The flag now needs a
  finding or a signal of Medium severity or above.

- **The report bar said "captured at" while showing when the server stored
  the capture.** It now shows when the agent captured it, from the custody
  record, with the collection time and delay in the tooltip; without the
  agent's time it says "collected at".

- **`agent_chaos.sh` did not clean up what it planted when it finished.** The
  cleanup only ran at the start of the next run, so persistence planted in a
  lab stayed for good. A run now schedules its own cleanup for the end, and
  `--cleanup` removes everything at once. The cleanup used to delete
  `/etc/ld.so.preload` outright, destroying a legitimate preload the host
  already had: an existing file is now kept and restored. The script also
  prefers the `chaos_maker.sh` next to it over stray copies, and `--version`
  no longer answers 1.0.1.

### Documentation

- **`verify_tls` is documented in `conf/config.yaml`.** Against a self-signed
  certificate the delivery simply failed, the agent logged `Delivery failed`
  with no reason, and the only explanation lived in the source. A setting that
  decides whether evidence reaches the server cannot live only in the code. It
  ships on, and the comment states what is given up by turning it off: proof of
  **who** is on the other end, not secrecy.

### Known gap this exposed

- **A failed delivery does not say why it failed.** A rejected certificate, a
  closed port, a wrong token and a server that is down all produce the same log
  line. That is the message separating "the lab is misconfigured" from
  "evidence is being lost", and today it separates nothing.

## [1.3.0] - 2026-09-18

Chain of custody that survives a redeploy, an agent that can be idle, and
two screen numbers that finally explain themselves.

### Fixed

- **The signing identity now survives a redeploy, and a change is declared**
  (`C-158`). The key that signs captures was resolved from the analyst key's
  directory, that is, from **configuration**, and configuration gets recreated.
  Observed during the lab cleanup on 2026-08-20: a plain change of deployment
  directory silently moved one agent's public key from `13e2eb55...` to
  `dcab6e89...`.

  The asymmetry was the defect. The UUID lives next to the database and
  survived; the key did not. Anyone verifying the chain would see the **same
  agent signing with two different keys**, with nothing explaining the change,
  which in a forensic exhibit is exactly the signal the opposing side looks for,
  and we were producing it ourselves.

  - The identity is **state**, and now lives where state lives: next to the
    database, alongside `.agent_id`. An explicitly configured path still wins.
  - The key is **inherited** from the previous location when the new one is
    empty. Without this, the fix itself would have changed the key across the
    whole fleet at once. It is a copy, not a move, so an older process still
    pointing at the old path keeps signing with the same key.
  - Every custody record now carries `agent_key_fingerprint` (SHA-256 of the
    SubjectPublicKeyInfo) and `agent_key_event` (`existing`, `migrated` or
    `created`). The fingerprint is present on **every** capture, not only when
    it changes: a field that shows up only on the bad day is a field nobody
    knows how to read. A new key is legitimate; being born silently is not.

  The new fields are inside the signed area: a tamperable custody field would be
  worse than no field.

- **The network badge arithmetic now adds up on screen** (`F-243`).
  Investigated and closed: it was **not** a counting error. The badge always
  summed the **subtree** (the process plus every descendant), while the detail
  panel always showed the process's **own** counters. Both numbers were right in
  their own scope, and they read as a contradiction because the scope was
  written nowhere.

  The fix writes the scope rather than changing the count: the panel shows both
  readings, labelled, including the total the badge displays; the badge tooltip
  breaks the number into drops plus retransmits and separates the process's own
  from its descendants'; and the badge legend, which said "network failures of
  the process", now states that it covers descendants too.

### Added

- **Idle mode for the agent** (`C-105`), off by default. Until now the daemon
  was not idle at all: it ran the heavy capture (eBPF, inventory, findings,
  encryption) on **every** cycle and only then talked to the server. Across a
  real estate that means paying the cost of a forensic capture all the time on
  machines where nothing happened.

  With `daemon.idle_mode` on, the cycle only talks to the server, and the heavy
  capture happens for a **reason**: the first cycle after start, the cadence in
  `daemon.capture_every`, or a command from the analyst. A cycle that does not
  capture writes **why**, with the time remaining: an idle agent and a stuck
  agent must not look alike to whoever reads the log at three in the morning.

  A commanded capture also resets the cadence, so an on-demand capture is not
  followed seconds later by a scheduled one.

  Turning it on changes what an agent does in the field, which is a decision for
  whoever operates it, not a side effect of an upgrade.

  **Stated limit, so the gain is not overstated:** this does not make the cycle
  cheap on its own. The check-in still forks `chronyc` and probes the host every
  round; that is item `C-106`, still open. What is solved here is the heavy
  capture no longer being mandatory every cycle. The cost reduction itself has
  **not** been measured on real hardware yet.

### Known gap opened by this change

- The **capture-level** custody record is still not shown in the report
  (`C-160`). The report shows custody per finding. The fields above are
  therefore visible to whoever queries the database, and not to whoever reads
  the exhibit, which is precisely who needs them.

## [1.2.0] - 2026-09-18

The report stops being only a screen and becomes an **exhibit**: it can be
downloaded, navigated across captures, and it answers when it has nothing to
show.

### Added

- **The report as a file again** (`C-149`). New route
  `GET /download/<uuid>?capture=<id>`, with `Content-Disposition`, reachable from
  the report bar and from a column of its own on the History screen. The file is
  named `sys-inspector_<host>_<YYYYMMDD-HHMMSS>.html`, carrying the **collection**
  time rather than the download time.

  Removing the execution modes in 1.1.0 had silently taken this away: obtaining
  the report came to depend on the browser's "save as", which produces an
  artefact with no origin stamp. In a forensic tool the report is the exhibit
  attached to the case.

  It lives on the server, not on the agent: an agent writing to the inspected
  host contaminates the target, the agent encrypts with the public key and cannot
  read what it collected, and the agent has no web server, so a download would
  mean opening a port on the most privileged process in the fleet.

- **Navigation between captures in the report bar** (`F-234`). Previous, next,
  jump to latest, and "capture N of M". The count is chronological, oldest to
  newest. An arrow with nowhere to go stays visible and dimmed instead of
  disappearing, because the edge of the collection is information. A single
  capture still states "capture 1 of 1".

- **A filter with no results now answers** (`F-244`). It states how many
  processes were examined and that the absence is the answer. Previously the
  tree simply emptied, and from the screen "no results" and "broken" were
  indistinguishable; that ambiguity had a correct filter reported as a defect.

### Changed

- **The pivot to the process now appears on every finding that concerns one**
  (`F-242`). It used to come only from the correlation, which fills in when the
  *reported path* is being executed; findings that name a PID directly
  (writable-and-executable memory, hidden process, thread divergence) were left
  without the shortcut, which were precisely the most specific ones. Measured
  before: 5 pivots across 33 cards.

  A finding that is not about a process still carries no button, and that
  absence keeps informing.

- **The screen and the file are built by one code path.** Two builds would be
  the silent-copy defect this project has already paid for, and here the cost
  would be higher: the attached exhibit would stop being the exhibit that was
  read.

### Documentation

- `docs/internal/architecture.md` and `docs/internal/diagrams.md` brought up to
  the current code (`C-148`): the real module map, the 33 eBPF probes and the two
  remaining controllers. Probes and score bits are now cited by **name** instead
  of by `file:line`, because every line citation from the previous revision had
  already expired.
- `docs/internal/cobertura-ameacas.md`: detection surface revised against 1.1.0,
  from 30 to 33 probes and from 9 to 25 `anomaly_score` bits, plus the rootkit
  collector and directed acquisition.
- `ROADMAP.md` records the 1.1.0 delivery and corrects the RBAC note: HTTPS and
  authentication are no longer optional.
- `F-216` closed without work: searched across the whole repository and the whole
  git history, there are no UML PNGs and there never were. The project's diagrams
  have always been Mermaid, which is text.

## [1.1.0] - 2026-08-20

Minor release with **breaking configuration changes**. The tool now has a single
execution path (agent plus server), HTTPS is the only transport, and the report
interface was reworked from what the process tree actually needs.

### Migration required

- **`mode: snapshot`, `mode: live` and `mode: local-live` no longer exist.** Use
  `mode: daemon` for the collector and `mode: server` for the dashboard; for a
  single machine, install both on the same host. A one-off capture that used to
  be `--mode snapshot --interval 20` is now `--mode daemon --once`.
- **`tls_enabled` and `use_tls` were REMOVED from the configuration**, not turned
  on by default. A configuration file carrying them keeps working (they are
  ignored), but plaintext is no longer reachable: the server refuses to start if
  TLS cannot be enabled, and the agent always speaks HTTPS.

### Added

- **Directed acquisition.** A suspect file or memory region is hashed, excerpted
  and, when it fits the declared byte budget, copied - with the hash SCOPE
  recorded, so a partial hash is never read as identifying the whole object.
- **Referral to bench analysis.** Every finding can state which analysis
  concludes what it cannot, why, and on which object. The tool collects enough to
  identify and direct, never the mass that proves (D-032), and that is only
  honest when it also says who finishes the job.
- **Rootkit hunting**, crossing the three module lists and the kernel taint, plus
  judgement of every library listed in `/etc/ld.so.preload` by package provenance.
- **SNI, `mount` and `pivot_root` probes**, completing "who with" where DNS does
  not reach (cache, fixed IP, DoH) and the container-escape step that follows a
  namespace change.
- **`--once`** on the agent: one capture cycle and exit, so a first run still
  fits on one line.
- **Report interface**: the inventory block collapses to give the tree the
  screen, columns are resizable by dragging the divider in the header, and the
  tree scrolls in both axes with the header staying in place.
- **Standards compliance document** (`docs/pt-BR/conformidade-normas.md` and
  `docs/en/standards-compliance.md`), stating what the tool covers of RFC 3227,
  NIST SP 800-86, NIST SP 800-92 and ISO/IEC 27037 - and what it does not.

### Fixed

- **The chaos generator did not run at all.** `chaos_maker.sh` carried CRLF line
  endings; bash reads a carriage return as part of the token and the script died
  on its first brace, so every scenario round measured an empty host. Worse, the
  daemon reported "capturing anyway" instead of failing, so a capture with
  nothing in it looked like the tool failing to detect. The command now fails
  loudly, with the reason and the tail of the log.
- **Two signals shared one icon.** `UNSAFE` and `KEXEC_LOAD` were both drawn as a
  radioactive symbol, which made a correct filter look broken.
- **Detail blocks that vanished.** Process Ancestry, Executable Provenance,
  Security Forensics and the probe-signal fields disappeared when they had no
  value. They now always render, in one of three states: a value, "looked and
  found nothing", or "not collected by this capture".
- **A hostile `/etc/ld.so.preload` could hang the agent.** Acquisition opened any
  path it was given; a named pipe planted there blocks forever. Non-regular files
  are refused, and opening is non-blocking.
- **Server protections.** HTTP Basic auth and the identifier allowlist, plus the
  legacy `/upload` route which was the only ingestion path with no token check.

### Changed

- **One execution path.** Three parallel implementations of the act of collecting
  became one; the two defective callers that silently skipped memory forensics
  stopped existing rather than being repaired.
- **Fleet screen**: severities in a single cell, every FQDN and address shown,
  the agent's status named as such with its last contact, and Last Seen, Next,
  Uptime and Status grouped under one label because they answer one question.
- **Flake8 runs on the whole repository**, not only `src/`.

### Known gaps

Recorded so their absence is not read as oversight: the report exists as a served
page and not yet as a downloadable file; the finding-to-process shortcut appears
only where the denounced path is currently executing; a filter that matches
nothing gives no feedback; and the user manual describing the new controls is
still pending.

## [1.0.1] - 2026-08-17

Patch release: forensic file-ownership now works on dpkg-based systems, plus repository and CI housekeeping.

### Fixed

- **File provenance on Debian/Ubuntu.** Package-owner resolution fell back to `dpkg` only when `rpm` was absent, but a host can carry the `rpm` binary with an empty database. Ownership now queries `rpm` first and falls back to `dpkg`, resilient to usrmerge and alternatives symlinks, so `/bin/sh` and friends resolve correctly. Content verification (`rpm -V`) runs only when `rpm` truly owns the file, instead of reading empty output as "intact" and masking tampering on a dpkg host.

### Changed

- **Continuous Integration is green again.** The Code Quality workflow had been failing on a package-ownership test since early August; with it fixed, the accumulated flake8/pylint backlog was cleared (dead imports, a lambda assignment, a wrapped comment) and style-only checks (E121, E226, W504, C0209) are ignored with a documented rationale.

## [1.0.0] - 2026-08-13

First stable release. The tool now runs as a distributed agent/server fleet with a normalized evidence model, a forensic report that reads as an investigation, and a single source of version truth.

### Added

- **Answer contract per finding.** Every finding now declares a **confidence** level (confirmed / probable / heuristic), so the report never presents a heuristic as a fact, and a **custody** level (none / metadata / hash / full) that states what was actually preserved of the artifact. The confidence badge sits next to the severity and modulates how to read it.
- **Manager command progress as a stepper.** A command fired at an agent (capture, scenario, restart) shows its real state as a three-stop stepper (enqueued -> on the agent -> done/failed) with the current stop highlighted, a live timer and the full result in the tooltip, so the automatic capture cadence is never confused with a command in flight.
- **Report didactics and cross-tab coupling.** A "how to read" strip (Findings -> Processes -> ATT&CK), a per-finding severity legend with the operator action, tooltips explaining each evidence field, and clickable pivots in both directions between a finding and its ATT&CK technique.
- **Distributed fleet.** Pull-model agents forward encrypted captures to a central server with a store-and-forward outbox, a prioritized ingestion queue, an audited command queue, per-agent capability reporting, and HTTPS with an auto self-signed certificate.
- **Runtime and anti-forensic detection.** Hidden processes (`/proc` vs kernel), thread-count divergence, writable-and-executable memory, on-disk binary replacement, untrusted loaded libraries, and immutable files in writable directories (ATT&CK T1222.002).
- **Cross-host time.** The clock offset of each agent is measured (via chrony) and travels with the capture, a prerequisite for a comparable timeline across machines.

### Changed

- **Version is a single source of truth** (`src/version.py`). Every surface that shows or stamps a version reads it: the Live web UI, the live and snapshot reports, the custody stamp, the RPM spec, `setup.py` and the scenario/install scripts. A guard test prevents the drift from returning.
- **Severity is read from a single named-signal decoder** (`risk.py`): the anomaly score is a bit field of distinct signals, not a magnitude, which fixes a gravity inversion where a defunct process outranked a deleted binary executing from `/dev/shm`.
- **Packaging split by role**: base, agent, server and scenarios, so an inspected host never installs the web server it does not run.

### Fixed

- The chaos test scenario no longer contaminates the host it measures: `/etc/ld.so.preload` points at a system-path library and a single dedicated process carries the runtime signal.
- Persistence events are emitted on the timeline, so the temporal correlation rules have real material to fire on.
- Report rendering escapes every host-controlled value; the pivot from a finding opens the originating capture, not the most recent one.

## [0.91.0] - 2026-08-06

### Changed - License

- **Relicensed from GPL-3.0-only to AGPL-3.0-only.** Sys-Inspector can be operated as a network service (multi-agent server and web dashboard), and the AGPL extends the copyleft to that case: anyone who runs a modified version and offers it to users over a network must make the corresponding source of their modified version available to those users. Under GPL alone, a modified version could be offered as a hosted service without ever sharing the changes. Relicensed by the sole copyright holder; the trademark policy in TRADEMARK.md is unaffected.

### Added

- **Finding entity**: a normalized unit of evidence shared by every collector, with a single severity scale (Info to Critical), an explicit `source` so the analyst can tell a runtime observation from a static check, the MITRE ATT&CK technique, the raw evidence attached, and a stable fingerprint for cross-capture deduplication.
- **Persistence enumeration**: systemd units, cron/at entries, `rc.local` and profile scripts, `/etc/ld.so.preload`, kernel module autoload, udev rules, PAM stacks and per-user `authorized_keys`. Baseline items are reported as informational; severity is raised only on real indicators (execution from user-writable paths, world-writable files, hidden names, recent modification).
- Findings are collected by the snapshot, daemon and live modes and travel inside the encrypted payload.
- First automated test suite (pytest), wired into the CI workflow alongside flake8 and pylint.

### Changed

- All execution modes now share a single storage layer, a single data shape and a single behavior: captures are always encrypted, including in live mode.
- Agent identity is stable and shared across modes.

### Fixed

- Snapshot hot columns (CPU, memory, PID count, alert score) were always stored as zero, which defeated timeline and alert sorting; `insert_snapshot` also returned `True` instead of the row id.
- The alert badge rendered a raw score number that repeated on every ancestor of the worst process; it now shows a severity level.
- Host-controlled data (command lines, file and library paths, usernames, cgroup paths) was interpolated into the HTML report without escaping, so a quote in a command line could break out of a tooltip attribute and leak text into the report. Evidence text is still shown faithfully, but is now inert.
- Live and server modes were calling a storage API that did not exist and could not render captures; both work again.
- Packaging issues reported by rpmlint (script shebangs, line endings, summary, SUSE rc link).

### Documentation

- Documented the new opt-in dashboard authentication and HTTPS in the README and in a dedicated `docs/en/dashboard_security.md`.
- Updated the README feature list to v0.90.16 and corrected the project structure (`scripts/` vs `tools/`).
- Adopted the i18n layout: English `README.md` with a language selector, Portuguese `README.pt-BR.md`, and narrative docs split into `docs/en/` and `docs/pt-BR/`.

## [0.90.16] - 2026-07-12

### Security

- **Dashboard Authentication (opt-in):** Added optional HTTP Basic Auth to the Fleet/Inspector dashboard, working over both HTTP and HTTPS. Disabled by default (`network.auth.enabled: false`) so existing deployments are unaffected. Credentials are stored as a PBKDF2 hash in `config.yaml`; generate it with `tools/gen_password.py` (run it on the host that serves the dashboard). When enabled without a hash, the server fails closed and rejects all requests.
- **Dashboard HTTPS (opt-in):** Added optional TLS for the dashboard (`network.tls_enabled: false` by default). When enabled, if the configured certificate/key are missing, a self-signed pair is generated automatically on first start (`src/core/tls.py`), so HTTPS works with zero manual PKI. Operator-provided certificates in the configured paths are honored instead. If TLS setup fails, the server falls back to HTTP rather than crashing.
- **Dashboard XSS Prevention:** Agent-supplied fields (`hostname`, `ip_address`, `os_info`) and the URL agent id are now validated against an allowlist and escaped before being rendered in the Fleet and Inspector views. A compromised agent can no longer inject script into the analyst's browser.
- **Setup Script Hardening:** `ensure_environment()` now resolves `setup_env.sh` only from fixed trusted locations (the packaged `tools/` directory and `/usr/bin/setup_env.sh`) instead of searching `$PATH`. This prevents execution of a malicious `setup_env.sh` when the agent runs as root.

### Changed

- **Toolbar active-state indicator:** The report toolbar now visually marks which sort (Process By) and which filter (Filters) are currently applied, using a reddish outline on the active badge. Sort and filter are independent, so both can be highlighted at once. The indicator uses `outline` (not `border`) to avoid any layout shift of neighboring icons. Clearing the filter keeps the active sort highlighted.
- **Symmetric toolbar:** The Process By sort buttons are now rendered as bare icons, matching the Filters block (the previous gray button boxes were an incidental style difference, not a semantic distinction).

### Fixed

- **Packaging Conflict:** Removed the divergent `[project]` table from `pyproject.toml` (stale version and an invalid `inspector:main` entry point) that could break the `sys-inspector` console script depending on the build backend. `setup.py` is now the single source of truth for package metadata.
- **Log Level:** The application now honors `general.log_level` from `config.yaml`. Previously the level was hardcoded to `INFO` and the configured value was ignored.
- **Leaf-node expander:** Leaf rows in the process tree emitted a literal `toggleBranch({node.pid})` because the string was not an f-string; the expander now uses the real PID.
- **Duplicate EDR-WAIT badge:** The frozen-process (EDR-WAIT) badge was emitted twice (once by the tag loop, once by a dedicated block); the redundant block was removed so it renders once.
- **WARN score tooltip:** The anomaly-score badge showed a placeholder ("Check Details"); it now lists the actual score reasons, noting when a higher score was bubbled up from a child process.
- **False-positive NET ERR on kernel threads:** TCP drop/retransmit events fired in softirq context were attributed to the running kernel thread (`ksoftirqd`, `kthreadd`) instead of the socket owner, flagging kernel threads with NET ERR. Kernel threads (PID 2 and its subtree) are now excluded from NET ERR badges, scores and tree aggregation; the socket-owning processes remain flagged correctly.

## [0.90.00] - 2026-03-16

### Added

- **Multi-Agent Architecture:** Transitioned from a single-run script to a continuous Daemon architecture.
- **Fleet View Dashboard:** Centralized Web UI (`/`) to monitor multiple connected agents and their online/offline status via heartbeat.
- **Time Machine (Forensic History):** Integrated SQLite storage with retention policies to allow browsing historical snapshots via the Web UI.
- **Live Pause Control:** Added the ability to pause the live incoming data stream for detailed forensic analysis of a specific moment.
- **Flask Web Server:** Embedded lightweight web server to serve the dashboards dynamically.

### Changed

- **Entry Point:** Deprecated `inspector.py` in favor of a unified `main.py` orchestrator supporting multiple modes (`snapshot`, `live`, `daemon`, `server`, `local-live`).
- **Database Engine:** Enabled SQLite WAL (Write-Ahead Logging) mode by default to support high-concurrency between the collector daemon and the web server.

### Fixed

- Resolved `[Errno 24] Too many open files` caused by unclosed database connections during continuous polling.

## [0.30.9] - 2025-12-05

### Added

- **Recursive Badge Propagation:** Alerts (`WARN`, `UNSAFE`, `NET ERR`, `SSH`) now "bubble up" from child processes to their parents in the HTML tree view. This allows quick identification of problematic branches even if the root process seems healthy.
- **Hierarchical Storage Topology:** The storage inventory now correctly maps the dependency tree: `Physical Disk -> Partition -> LVM/FS -> Mount Point`.
- **Network Topology:** Added automatic detection of Default Gateway and DNS Servers in the inventory header.
- **Logo Support:** The report generator now looks for `/etc/sys-inspector/logo.png`. If found, it converts the image to Base64 and embeds it in the report header.
- **Chaos Maker (English):** Fully translated `chaos_maker.sh` to English and improved cleanup routines. Added specific simulation for "Unsafe Library Loading".

### Changed

- **Default Arguments:** `inspector.py` can now be run without arguments.
  - Default Duration: `20` seconds.
  - Default Output: `/var/log/sys-inspector/sys-inspector_v{VER}_{HOST}_{DATE}.html`.
- **HTML Report Layout:**
  - Added "Storage Topology" print button.
  - Added `[UNSAFE]` filter button to the controls bar.
  - Improved readability of Disk I/O details.
- **Code Quality:**
  - Complete refactoring of `inspector.py` and `report_generator.py` to achieve **10/10 Pylint** score.
  - Resolved global variable warnings and reduced function complexity (Cyclomatic Complexity).
  - Strictly formatted with `flake8`.

### Fixed

- Fixed layout breakage when a disk had multiple partitions.
- Fixed `flake8` warnings regarding whitespace around operators and multiple statements on one line.
- Fixed `pylint` warnings about global variable usage in BPF callback handlers.

## [0.20.0] - 2025-11-28

### Added

- **Core eBPF Architecture:** Replaced legacy `psutil` polling with event-driven Kernel probes (kprobes/kretprobes) for `execve`, `openat`, `vfs_read`, `vfs_write`, and `tcp_v4_connect`.
- **Enterprise HTML Reporting:**
  - Interactive "Accordion" style process tree.
  - Sticky Header for easy navigation in large reports.
  - Visual Badges for CPU Load, Priority (Nice), and Anomaly Scores.
  - Embedded CSS/JS (Single-file portability).
- **Deep Forensics:**
  - Real-time MD5 hash calculation of executed binaries.
  - Context capture: SSH Origin IP, Sudo User, and Multiplexer (Tmux) detection.
  - Anomaly Detection: Heuristics for execution from `/tmp`, `/dev/shm`, deleted binaries, and suspicious environment variables (`LD_PRELOAD`).
- **Storage Topology Mapping:**
  - Correlation of open files to physical devices.
  - Explicit **HCTL (Host:Channel:Target:LUN)** display for SAN/Mainframe zoning analysis.
  - Persistent path resolution (`/dev/disk/by-path`).
- **Accurate Metrics:**
  - Distinction between Virtual Memory (VSZ) and Physical Memory (RSS).
  - CPU Usage % calculation based on tick deltas during capture window.
  - Lifetime I/O stats vs Window I/O stats.

### Changed

- **Project Structure:** Modularized into `src/sys_inspector` package layout (PEP 8 compliant).
- **Quality Assurance:** Strict adherence to Pylint (10/10) and Flake8 standards.
- **License:** Project released under GPL-3.0-only.

### Fixed

- Solved "Feedback Loop" where the inspector traced its own I/O operations.
- Fixed library enumeration to capture dynamic libs at process spawn time.
- Fixed visual layout issues in HTML header preventing overlap of values.

---

## [0.1.0] - 2025-11-28

### Initial

- Proof of Concept (PoC) for eBPF integration.
- Basic `execve` snooping.
