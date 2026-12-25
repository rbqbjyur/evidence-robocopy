# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 2.11.0 - 2026-12-25

### Known issues
- A Ctrl+C pressed while the script starts one short program after another
  (between the last answer and the copy, or in the first second of a run)
  doesn't always stop the run: seen once, while 2.10.0 was tested. A run
  that has stopped says STOPPED.
- When the window is resized on the last frame, the new layout can take up
  to 10 s, and a `q` pressed meanwhile is lost. Pressed again, it works.
- A copy that can't place the script in the destination set directory can
  still end in PASS: a new set then has no copy of the script. A warning
  and the summary's Script copy line say so. Not new in 2.11.0.
- On a destination given by a `subst` letter, the free space sometimes can't
  be read. The copy then goes on without comparing it with the size of the
  evidence, and a warning says so. If the volume fills up, the run fails.
  Not new in 2.11.0.
- A run with the plain output that stops within about 5 s of its start, with
  github.com not answering, can leave the update check's small files
  (`evidence-robocopy_update_check_*`) in `%TEMP%`. Not new in 2.11.0.

### Fixed
- The history written beside the evidence was read back against a working
  copy in TEMP that nothing had checked. With TEMP full, or that copy
  unreadable, at that moment, the history could be written empty or cut
  short and the run still end in PASS ("Record written: PASS"). The evidence,
  the hash records and the sealed run record, with its complete history,
  weren't affected. The working copy must now be whole, and so must the seal
  file; otherwise the run ends in FAIL. In every version since 2.0.0.
- A listing robocopy made in TEMP and the script then converted there wasn't
  checked for being whole. With TEMP full at that moment, the metadata check
  could report no differences where there were some; the SHA-256 check wasn't
  affected. A listing cut short now fails the run (for the links left behind:
  a warning). Not new in 2.10.0.
- A path near cmd's line limit (8,191 characters) could stop the script after
  the copy, with no result and no run record (exit code 255). The script now
  carries on, and a file with such a path fails the run, with its record. In
  every version since 2.5.0.
- A window resized during the copy and back again could leave the live
  display's environment and its Source and Destination sections laid out for
  the other width. Only the display was affected. In every version since
  2.6.0.
- Evidence that isn't in a set, copied again into the set made from it,
  could pass when that set had lost its history and the record of an earlier
  run: the Run records row said the records left matched the history, and
  nothing said it was gone. Each run record found without a history is now
  named and fails the run. The evidence was verified against its source as
  usual. Not new in 2.10.0.
- A path that leads to another volume through a junction, a symbolic link or
  a volume mounted at a folder was taken to be on the drive letter's volume:
  the log and the history named that volume's label, serial number and file
  system, and the checks for free space and for FAT32's file size limit went
  by it. The evidence and its hashes weren't affected. Not new in 2.10.0. Now:
  - Behind a mounted volume, that volume is recorded and checked.
  - Behind a junction or a symbolic link, the volume is recorded as not
    determined, with a warning. The file size limit isn't checked there, and
    times are compared exactly, unless the other side is FAT or exFAT or on a
    network path (to 2 s, as before).
  - Free space is the volume's that the path leads to.
  - `/relocate` refuses a path through a junction or a symbolic link, also
    where it stays on one volume, and a copy no longer offers the move there.
- The live display's Copy bar could show a large file as copied while
  robocopy was still copying it, then fall back (33 % to 7 % at the start of
  one copy). Only the display was affected.

### Changed
- The refusal for too little free space, and the one for a file too big for
  the destination's file system, give sizes alone ("11.50 GiB needed"),
  without the byte counts. The free-space check adds in whole millions of
  bytes, rounded towards needing more: less than 4 MiB more than before.
- Six messages that worded each cause of the same outcome separately are one
  sentence each, true of every cause: the destination set directory couldn't
  be created; a history beside the evidence couldn't be matched; a run's seal
  couldn't be matched with the history; the Hash row when nothing was
  compared; the script copy being replaced; a record not confirmed in the
  destination. The verdicts are the same.
- Three more failures have one message each in place of one for each cause: a
  probe file that was made and can't be found, a hash record short of rows,
  and custody files not all confirmed in the destination. When a set couldn't
  be moved, `/relocate` says where it still is, no longer that nothing was
  changed. The verdicts are the same.
- The time since the clock's last synchronisation is given in hours, from two
  days on in days, and as "under 1 h" below one hour. Until now also in
  seconds and minutes.
- The Script check fails when the previous run used the same version and its
  record has no log to take the script's SHA-256 from; until now it was a
  warning. Such a run already failed, on its Run records check. A version or
  a needed SHA-256 that can't be read from that record is now one message
  each. A version with a dot too many at its start or end ("2.11.0.") is no
  longer taken as a valid one.
- A rerun from a source set whose history is lost, or can't be matched with
  its run records and doesn't fit the destination's, into a destination set
  that has a history now stops before copying. Until now such a run could
  still copy, and failed in every case.
- A copy of the script alone no longer makes a directory a set; the history
  or the records directory does. With the script in the root of a drive, a set
  on that drive was refused as a source, a directory on it as a destination
  ("inside a set"), and so was one raw evidence directory of several. A script
  copy beside one evidence directory and nothing else is still a set as the
  source, given by either directory. A destination that holds only a script
  copy is now a new set, without the question whether to continue. One that
  holds a script copy beside a partial first copy, with neither history nor
  run records, is now refused, as it already was without the script copy.
- A destination inside the source under another path is found by a probe
  file: an empty file lies in the destination set directory while the source
  is listed before the copy, and if the listing names it the run stops, with
  nothing copied. Until now raw evidence was compared by its name and its file
  ID with each directory above the destination, when the destination was
  given. New with it:
  - A share or a drive letter that starts below the source is recognised.
  - Copies from a set are checked too. A destination inside the target of a
    source set's linked evidence directory was accepted, and the copy went
    into the evidence it was reading. Not new in 2.10.0.
  - A directory that only shares the evidence directory's name
    (`F:\EV01\Copy` for `E:\EV01`), and the same place on a clone of the
    source's volume, are no longer refused.
  - In the bad case the empty file, and the set directory if the run made it,
    have been inside the evidence. Both are removed and the reason names
    them. The run ends there; until now the destination was asked again.
  - A run closed or killed while it lists the source can leave the empty
    file in the destination. The same copy run again then stops and names it,
    if nothing else was put there since.
  - A source that can't be listed at all stops the run before the copy. One
    that can only be listed in part is a warning, and the copy fails on that
    part as before.
- Raw evidence can be copied to a destination reached through a junction or a
  symbolic link, as a set could, and can itself be given as one. 2.10.0
  refused both, since file IDs can't be compared through a link. A source that
  is a link or a mounted volume is a warning.
- A source set is refused when the directory above its set directory holds a
  history or run records: it is part of that set's evidence. Until now a
  script copy in either directory counted too, and the set could still be
  given by its evidence directory, so that `/check` wrote its record into the
  other set's evidence.
- The live display starts with one page: a box for the source, a box for the
  destination, and the warnings below them as they are found. Until now each
  question had a frame of its own, and the warnings came with the copy. New
  with it:
  - This computer and the source are checked before the destination is asked
    for, so that question comes some seconds later. The destination's
    warnings, the update check's, the time zone's and "No history or reference
    record" still come after it. If those first checks warned, they run again
    after the last answer (some seconds), and the run records what they find
    then.
  - A question waits while the window is smaller than 80 x 24, with a line
    saying so. A run whose options answer every question doesn't wait.
  - With `/nonforensic`, a source and a destination that overlap are asked for
    again as before, and the source is checked again.
  - The questions, what an answer means, the options and the plain output are
    the same.
- The warnings come in another order in the log and the summary: this
  computer's and the source's first, then the update check's, the time's and
  the destination's.
- The message for a run's sealed history that doesn't fit the history a copy
  continues also covers one that couldn't be read. The verdict is the same.
- The help (`/?`) describes the start page. Which destinations are refused,
  and how the live display is laid out, are now a few lines each: a refusal
  gives its reason, and the README has the rest.

### Removed
- The menard art at the top of the live display while the run works and with
  its result. It took rows the lists weren't filling, so the screen shifted
  when a warning needed them. The start page has it in a window of 35 rows or
  more.
- A file whose path is too long for cmd and its tools (over about 4,000
  characters) is no longer named in the log and the summary. The run still
  fails: the files listed are counted against those hashed, and the hash
  record's rows after sorting. Until now the limit was a full path of exactly
  4,000 characters; a file just over it that can be hashed and recorded on
  both sides is now verified like any other.
- Robocopy's output lines are no longer counted against those written into
  the log. A line can be left out of it by a path of over about 8,100
  characters, and such a run fails anyway, or by `%TEMP%` being full while
  the log is written. The evidence's hashes and its metadata check don't
  depend on those lines.
- A file in the staged run record that the run doesn't write is no longer
  looked for before the record is sealed. One would be written unsealed, and
  the next copy or `/check` fails on it. A record file that is missing, empty
  or can't be hashed still means no run record and FAIL, now in one message.
- The warning that a drive root holds fragments recovered by file-system
  repairs (`FOUND.nnn`, `LOST.DIR`). They are still copied and verified.
- The separate look for unfinished run records (`<UTC>.partial`) before the
  copy. The history's check before the copy, where there is a history, and
  the check after every copy still warn of them.
- The header in the log of a run stopped before its header was written. That
  log, kept in `%TEMP%`, still gives the reason.
- The refusal of a destination or relocation target more than 256 directories
  deep. The check for a set above it still walks up 256 directories.
- The warning that a volume's file system couldn't be read. Every copy from or
  to `C:` without elevation gave it, and `C:` is NTFS, so its reason (FAT and
  exFAT keep times to 2 s) didn't apply. A `subst` letter gave it too, but
  robocopy allowed a FAT32 copy there the 2 s by itself. The log's Volume line
  still says "file system unknown". A path through a junction or a symbolic
  link has a warning of its own (above).
- The clock warning for leap indicator 3 alone. The clock is still warned
  about when its last synchronisation is unknown or over 168 hours old, or
  its reference is the machine's own clock.
- The second SHA-256 check of the history a run continued, made when the
  run's own record couldn't be sealed or written and that history is written
  beside the evidence instead. Such a run is a FAIL, and the next one checks
  that history against the sealed run records. The message no longer says it
  was written unchanged.
- The closing "any key" wait on a Windows without `timeout.exe`: input is
  taken as redirected there, so the run ends without waiting.
- The version of a script copy made by 1.x is no longer read; it is shown as
  unknown.
- The live display's Source and Destination sections, with the History row,
  one below the other in a window under 100 columns wide. Such a window now
  shows the environment and the progress without them. A forensic run's log
  has them all; a `/nonforensic` run, which keeps no log, shows them in a
  wider window or in the plain output.
- The live display no longer looks a large file up by name to say which one
  is being copied. After a large file that robocopy couldn't open, it names
  the file before the one being copied, and the bar lags by as much, until
  that part of the copy ends. The ERROR line under the bar names the failed
  file, and the run fails, as before.
- The list of older run records a copy wrote when the set it copied had run
  records but no usable history (`…_runs_outside_history.csv`). Such a copy
  fails, as before, and starts the history again. Every later copy or
  `/check` of that set now fails too, naming each run record the history
  doesn't list; until now it warned of them and could pass. The same goes
  for a set in which an earlier version wrote the list.
- `chkntfs` as a second way to read a volume's file system where `fsutil`
  can't. Where `fsutil` failed in testing, `chkntfs` failed too.
- `/update` no longer compares the download's version line with the release.
  The download's SHA-256 must still be the published one.
- After `/update` has replaced the script from an open Command Prompt, that
  one run, in the plain output, waits for Ctrl+C at its end as a
  double-clicked one does. Until now it ended without waiting.

## 2.10.0 - 2026-12-23

### Known issues
- A Ctrl+C pressed while the script starts one short program after another
  (between the last answer and the copy, or in the first second of a run)
  doesn't always stop the run: seen once in two tries, not tried on 2.9.4.
  A run that has stopped says STOPPED.
- When the window is resized on the last frame, the new layout can take up
  to 10 s, and a `q` pressed meanwhile is lost. Pressed again, it works.
- A copy that can't place the script in the destination set directory can
  still end in PASS: a new set then has no copy of the script. A warning
  and the summary's Script copy line say so. Not new in 2.10.0.

### Added
- A copy of raw evidence compares the source's file ID with those of the
  destination set directory and of each directory above it, and refuses a
  match on the same volume serial number, or on one that can't be told.
  Until now a destination inside the source was taken when its path didn't
  show the evidence directory's name (a `subst` letter or a second share
  that starts at it), and the copy ran into the source. A file ID that can't
  be read is a warning. A share or a drive letter that starts below the
  evidence directory still isn't recognised (README, "What it does not do").

### Changed
- The live display holds the whole run, on the console's second screen: the
  questions, each under the answers so far; the checks before the copy; the
  progress; and the result, in place of the progress. The last frame stays
  until `q` or Ctrl+C is pressed (before, any key), and the console then
  shows what it showed before the run: the result block, and the summary of
  a `/nonforensic` run, are no longer printed after it. A `/nonforensic`
  run's failures and warnings are therefore only on its last frame, or in
  the plain output. With `/nopause` the display closes by itself and the
  result is printed.
- A run whose input or output is redirected has the plain output (before,
  the display's frames went into the file).
- A run stopped with Ctrl+C and Y removes its working files from TEMP, puts
  the code page back and ends in a STOPPED block saying how far it had got,
  with the path of a log left in TEMP, and exit code 1; the plain output at
  a console too, which left the files and UTF-8 behind. Not while `/update`
  is still checking or downloading (README, "What it does not do").
- At a console the exit code is the one the run writes as its last step. A
  run that ends in any other way gives 1. Not so while `/update` is still
  checking or downloading, without a usable TEMP, or with a script path and
  options of over 3,000 characters (such a run has the plain output): these
  end as before.
- A copy of raw evidence refuses a destination reached through a junction or
  a symbolic link, and a junction or a symbolic link given as the source: a
  destination inside the source can't be told through one, and a copy ran
  into its source that way. Give the directory's own path.
- Sizes are in KiB, MiB, GiB and TiB with two decimals (before, MB and GB
  with one): in the messages about free space and the FAT32 file size limit,
  where byte counts stay in full and the size in brackets now starts at
  1,024 bytes (before, at a million), and in the live display's copy line,
  each size with its own unit (`1.23 GiB of 4.50 GiB`).
- Every question has one form: a rule, the question with its default in
  brackets, what is expected, then `> `. A refused answer is asked again
  whole, with the reason above the `> `. Every answer means what it did
  before.
- The result line says what the verdict covers: `RESULT: PASS - every file
  matches the reference record (exit code 0)`; a FAIL names the checks. The
  block ends with `Finished: <UTC>, after <h>:<mm>:<ss>`, in the log too.
- A run stopped before the copy or the check reads `RESULT: STOPPED`, with
  the reason and each check as NOT RUN (before, `RESULT: FAIL` with a "Run
  aborted" row). The exit code is still 1.
- With the plain output the window stays open until it is closed or Ctrl+C
  is pressed (before, any key closed it). There is no wait with redirected
  input, or from an open Command Prompt.
- The log's header has a new order: a title line
  (`evidence-robocopy <version>: <what the run does>`), then start, host, OS,
  account, mode, script, SHA-256 and log, the other settings, the warnings
  (before, first), and Source, Destination and Run history, each opened by a
  rule. The User field is now Account, with `(elevated)` where the
  run is, and Account SID; the other fields keep their names and values, and
  the history's User column is unchanged. The log of a stopped run also gives
  the OS, the mode, the elevation and its own path. The live display's
  environment follows the same order.
- The banner is one line, with no author or licence, and its tip says that a
  click can pause the window until Esc or Enter. NOT RUN has no colour
  (before, yellow).
- `/nonforensic` with both `/source` and `/destination`, one inside the
  other, stops at once (before, after ten refusals).
- A run takes longer to start. On the test machine a copy of 6 files took
  64 s (2.9.4: 52 s) and one of 200 files 140 s (134 s), one run each: the
  difference doesn't grow with the number of files.
- `timeout.exe` and `choice.exe` join the Windows programs used, to tell a
  console from redirected input and output, and to read the `q`. Without
  either, the run has the plain output.
- README: the advice on opening the CSVs is for any spreadsheet (before, for
  Excel alone): import them as UTF-8, every column as text.

### Fixed
- With the Windows Time service stopped, a run ended in a syntax error
  before the copy, with nothing copied and exit code 255, or 0 when the
  script was typed at an open Command Prompt. It goes on, with the warning
  that the clock's status couldn't be read.
- An update check answered with something other than GitHub's redirect (a
  captive portal's page) ended the run in the same way. It goes on, with the
  warning that the answer named no release.
- UTC times were worked out with the registry's offset (`ActiveTimeBias`)
  alone, and were wrong, with no warning, where Windows was running with
  another. A run now uses the offset Windows is running with (`w32tm /tz`),
  and warns when the registry's differs, naming both. The registry's is used
  only where the running one can't be read, with a warning that says so.
- A junction, a symbolic link or a mounted volume in place of the
  destination's evidence directory is refused. Until now the evidence was
  written to and verified at its target, outside the set, and the run passed.
- `/check` and `/relocate` refuse a set whose evidence directory is a
  junction, a symbolic link or a mounted volume. Until now they verified its
  target, outside the set, and could pass. A copy from such a set goes on,
  with a warning, and isn't offered the move to the new location instead.
- Ctrl+C at a question could be taken as Enter: the default source, or the
  copy where a copy or a move was offered. At a console only Enter counts as
  Enter; after Ctrl+C and N the question is asked again.
- During a copy the live display was drawn over cmd's question after a
  Ctrl+C ("Terminate batch job (Y/N)?"), which then waited unseen. Nothing is
  drawn once robocopy has ended, so the question stays until it is answered.
- The start was slowed by each file beside the script (0.2 to 0.4 s each)
  when looking for a default source. It stops at the first file that rules
  one out.
- The live display's copy bar no longer overflows within a single file of
  over 21 TB.
- After Ctrl+C with the live display on, a classic console was left on the
  display's screen; on a slow machine the stop could also go unreported, with
  the working files left in TEMP and the console at UTF-8.
- `/update` left two variables of its own in an open Command Prompt.

## 2.9.4 - 2026-11-15

The project is now called menard. The script keeps its name,
`evidence-robocopy.bat`, and the repository its own; records, file names,
the update check and `/update` are unchanged, and the history's Script cell
and the log's Script field still read `evidence-robocopy <version>`.

### Known issues (found 2026-12-22; fixed in 2.10.0)
- With the Windows Time service stopped, a forensic run, `/check` and
  `/relocate` end in a syntax error, with no result block. Nothing is copied
  or recorded, but typed at an open Command Prompt the script returns exit
  code 0 (from a batch file, `cmd /c` or PowerShell, 255).
- A destination inside raw evidence, reached by a `subst` letter, a second
  share or a junction, isn't refused, and the source is copied into itself.
- A junction, a symbolic link or a mounted volume in place of a set's
  evidence directory is followed: a copy writes and verifies the evidence at
  its target, outside the set, and `/check` and `/relocate` verify that
  target. The run can pass.
- UTC times are wrong, with no warning, where Windows runs with another
  offset than the registry's (`ActiveTimeBias`): seen where
  `RealTimeIsUniversal` is 1 and the time zone was changed.

### Added
- The banner at the start opens with the menard art and the version;
  none with `/nopause`.
- The live display shows the art at its top in rows the Failures and
  Warnings lists aren't filling: they keep the rows their lines need, at
  least 3, and the art makes way once they need more; nothing else gives
  up a row for it.

### Changed
- The banner's first line reads `Script: menard (evidence-robocopy)`
  (before, `Script: evidence-robocopy`), and the help's first line
  `menard <version> (evidence-robocopy): evidence copy and verification`.
- The live display's title starts with the name and version:
  `menard 2.9.4 - Progress (...)` (before, `Progress (...)`).
- The README is titled menard, with the banner's art under the title.

## 2.9.3 - 2026-11-14

### Fixed
- In a destination set directory that can't be listed (an elevated run's
  empty drive or share root that denies the account listing), the
  same-directory probe's file was created and left there, but the
  destination was refused as "the probe file ... couldn't be created".
  The refusal now says the directory couldn't be listed and names the
  file to remove by hand.

## 2.9.2 - 2026-11-14

### Known issue (found 2026-11-14; 2.9.0 and 2.9.1 the same by the code)
- In an elevated copy run whose destination set directory is an empty
  drive or share root that denies listing, the zero-byte probe file the
  run creates there can be neither seen nor removed: the run is refused,
  saying the probe file couldn't be created, and the file
  (`evidence-robocopy_same-directory-probe_<n>.tmp`) stays until removed
  by hand. In 2.9.0 and 2.9.1 any empty directory that denies listing
  does the same.

### Fixed
- Any directory in a records directory whose name ends in `.partial` was
  taken as an interrupted write-back: a warning, outside the history,
  so a file inside one the script didn't write (`notes.partial`) was
  named in no finding and the run could pass. Only `<run UTC>.partial`
  is one now. Any other directory there whose name isn't a run's UTC
  time fails the Run records check; a history restart no longer lists
  one as a run record outside the history, after which later copies only
  warned about it. The check of a run's UTC time also let through a
  name starting with `;`, in the history's run cells too.
- A directory in a records directory that isn't a run record set the
  history beside the evidence aside, as one that doesn't match the
  sealed run records; on a rerun the destination set's history could
  then be continued without checking that the two sets are one line of
  copies. It no longer decides which history is continued; the Run
  records check still fails on it.
- A restart's list of the run records outside the history recorded a
  seal that couldn't be hashed as `none` (no seal). It records `unknown`
  now, and later copies fail on it, saying so.
- A run record file that couldn't be read failed the seal check as "has
  changed since it was sealed". It is reported as couldn't be read, as
  are a run record's seal that couldn't be read where the history or a
  restart's list gives its SHA-256, a custody file that couldn't be read
  back after the write-back, and a script copy in the destination whose
  SHA-256 couldn't be read.
- The Hash row for a reference record that couldn't be read said "0 of
  0 files in the reference record match the destination". It says the
  reference record couldn't be read (in `/nonforensic`, this run's
  hashes of the source).
- A history beside the evidence that couldn't be read, or was empty, was
  set aside as one that doesn't match the sealed run records. It is set
  aside as one that couldn't be read.
- A write-back that failed only when the run record was renamed from
  `<run UTC>.partial` said "Only 6 of 6 custody files reached the
  destination intact". It says every file arrived intact and the rename
  failed; one whose staged files couldn't all be listed, or that found
  no file of the run record to write, says that.
- The Copy row of a run whose custody records' pass failed gave the
  evidence passes' counts alone ("47 files copied, none failed"). It
  leads with the custody pass's failure.
- In an elevated run, an empty directory that denies listing was read as
  empty (robocopy reads it, DIR doesn't), so a destination that should
  have been refused was copied into and the run failed at the
  write-back. Anywhere but a drive or share root, a directory DIR can't
  list is now one that couldn't be listed, elevated or not.

## 2.9.1 - 2026-11-14

### Known issues (found 2026-11-14; 2.9.0 and earlier the same; fixed in 2.9.2)
- Any directory in a records directory whose name ends in `.partial` is
  taken as an interrupted write-back: a warning, outside the history.
  One the script didn't write (`notes.partial`) gets the same warning,
  and a file inside it is named in no finding, so the run can pass. The
  script only writes `<run UTC>.partial`: any other name in that warning
  is a directory it didn't write.
- A run record file that can't be read fails the seal check as "has
  changed since it was sealed".

### Fixed
- A hash row lost before its hash record was written went unnoticed:
  rows were added unchecked, and the record was counted only against
  the rows added. The destination was still compared with the reference
  record file by file, so a run could pass with its sealed destination
  hash record a file short. Each hash record's rows are now counted
  against the files hashed; a record short of them fails the run,
  naming the record.
- A leftover `<run>.partial` directory whose name holds `&` ran the rest
  of its name as a command when its warning was noted. The name is now
  written as text.
- A destination or relocation target too deep for the checks to walk up
  to its drive or share root (they walk up at most 256 directories), or
  one with a directory above it that couldn't be worked out, was taken
  as having no set above it (and, for a raw source, no directory named
  like its evidence directory). It is now refused, with the reason.
- A reference record that couldn't be read failed the Hash check as
  "nothing was verified: the reference record lists no files"; it now
  fails naming the record as unreadable. A history restart's list of the
  run records outside the history that couldn't be read failed each run
  record it lists as "not in the history"; the list itself is now named.
- `/update`, `/yes-to-all`, `/nopause` and `/no-update-check` given twice
  were accepted; they are now refused, as the other options are.

### Changed
- The seal's list of record files is taken from the table the record's
  files are checked against, not from a list of its own. The seal's
  lines are unchanged.

## 2.9.0 - 2026-10-28

Known issue (fixed in 2.9.1): a hash row lost before the destination
hash record was written went unnoticed, so a run could pass with that
record a file short.

### Added
- A destination that is the source's set directory under another path is
  refused before anything is written. The overlap check reads a drive
  letter mapped to a share as the share's path (the refusal names the
  mapping), and once the destination is settled and a rerun confirmed a
  zero-byte probe file is created in the destination set directory and
  looked for through the source's path, which catches one directory
  under two paths of any kind. Until now a set reached by a mapped drive
  letter and by its UNC path (either way round, or the share root), or
  by a `subst` drive and the real path, was "copied" onto itself: nothing
  was copied, every check passed, and a sealed run record and a PASS
  history row claiming a copy from the one path to the other were
  written into the set. `/nonforensic` refuses the same case.
- A drive letter mapped to a share is treated as the network share it
  is: times are compared to 2 s, as for a UNC path (they were compared
  exactly); the log header names the share ("network drive mapped to
  \\server\share") and the history's volume cell reads "network
  drive" where it read "file system unknown"; the warning that the
  volume's file system couldn't be read isn't raised for it.
- When the directory being hashed can't be reached any more (a share or
  a device gone), after 5 files in a row couldn't be read the hash pass
  checks that the directory is still there and, if it isn't, records
  the files left `UNREADABLE` without trying each (a failed read, a 2 s
  wait and a retry per file before). The run fails as before.

### Fixed
- A destination inside a set deeper than one level (for example an empty
  directory inside the evidence directory), reached by a path the script
  couldn't match with the source's (the share under another server name,
  a drive letter mapped to it, a `subst` drive), was taken as a new set
  and the source's evidence directory copied into itself, over and over,
  until the copy failed or was stopped (every 2.x release; the v2.8.2
  release notes state it). Only the parent of the directory given was
  looked at; now every directory above it is, and one holding custody
  files makes it a directory inside a set, which is refused by whatever
  path it is reached. A `/relocate` target inside a set is refused the
  same way. For raw evidence (no custody files above the source) a
  destination below a directory named like the evidence directory is
  refused instead, with the reason.

### Changed
- A destination that was there at the prompt and can't be reached when
  the run starts aborts with "The destination (...) can't be reached any
  more ..." instead of "Could not create the destination set directory."
- The help describes the self-copy refusal and the mapped-drive rules;
  the README states them, and that backup mode over a share depends on
  the account's rights on the server, that Windows asks before a script
  opened from a share named by its IP address runs, and that a NAS is
  untested. The help and README say that a Windows file server kept
  nothing of a `/j` copy in its own cache (one server tested).

## 2.8.2 - 2026-10-27

### Known issue (every 2.x release; found 2026-10-28)
- A destination inside the source set, given by a path the script doesn't
  recognise as the source's (the share under another server name, a drive
  letter mapped to the share, a `subst` drive), is taken as a new set and
  the source's evidence directory is copied into itself, over and over,
  until the copy fails or is stopped. The files already in it aren't
  changed, but the evidence directory gains the copies. Until the next
  release fixes it, give a destination outside the source set, whatever
  path you reach it by.

### Fixed
- A run could pass with a run record whose history left out the runs
  before it. The history a run continues is copied into its record at
  the end, and that copy wasn't checked: had the history become
  unreadable or gone since it was checked before the copy (a device
  removed, access changed, TEMP full), the record's history held this
  run's row alone or only part of the history, and a history edited
  during the run was sealed as found. The next run failed on that
  record. The history's SHA-256 is now taken when it is chosen and the
  copy must have it; otherwise the run fails and its record is kept in
  TEMP, not written. The history written beside the evidence when a
  record can't be completed is checked the same way; when it doesn't
  match, the destination's history is left as it is.
- A zero-byte file took the SHA-256 of empty input from its size alone,
  without being opened, so one that couldn't be read counted as hashed.
  It must now be opened and read with nothing in it; otherwise it is
  tried again and recorded `UNREADABLE`, as any other file, the log
  saying it "is listed as 0 bytes but couldn't be opened and read".
- A zero-byte file named `nul`, or whose name ends in a space or a dot,
  was recorded `UNREADABLE` (one ending in a dot beside a twin without
  it took the twin's size), so a first copy holding one failed, and
  every later copy of that set with it. The size now comes from
  robocopy's listing, which names each file exactly.
- A directory is checked again once it has been listed: one lost while
  it was being listed (a device removed, access changed) is reported as
  a directory that couldn't be listed, never read as a shorter listing.
- `findstr` was still run by its bare name in one place (telling a
  pattern from a name in the drive-root tables), so a `findstr` in the
  current directory would have run there instead of Windows' own.

## 2.8.1 - 2026-10-26

Known issue (in every 2.x release so far, fixed in 2.8.2): a run could
pass with a run record whose history left out the runs before it, if the
history it continued became unreadable, disappeared or changed between
its check before the copy and the end of the run. The next run fails on
that record.

### Fixed
- In the live display, the Hash (SHA-256) bar didn't move while a few
  large files were hashed: the display redrew during hashing only every
  25 files, so a set of four segments showed 0 % until the stage was
  over, and a set of 25 large segments would have shown no progress for
  minutes. It now also redraws once 100 MB of file contents have been
  hashed since it last checked, at most every redraw interval. A single
  file still counts as one step: the bar moves between files.
- After a forensic run with the live display, the result block printed
  on the normal screen said the warnings and failures were "listed
  above", where nothing is listed since 2.8.0 (the summary goes to the
  log). It now says "listed in the log"; the log's own block, the plain
  output and `/nonforensic` keep "listed above".

## 2.8.0 - 2026-10-26

### Added
- `/no-update-check`: no request to github.com for the latest release; the
  header's Latest release field says so, with no warning. Not with
  `/update`.
- Free space is checked before the copy: the bytes the passes will copy
  (from the listing made before them), plus a margin of 1 % and 64 MB for
  the run record and the file system, against the destination volume's
  free bytes (`fsutil volume diskfree`, else `dir`). Too little stops the
  run before anything is copied, with both numbers; free space that can't
  be read is a warning, and the copy goes on. A FAT32 or FAT destination
  with a source file of 4 GiB (FAT: 2 GiB) or more stops the run too,
  naming the file: the copy would have failed part-way.

### Fixed
- A directory that couldn't be listed (access denied, missing, or the
  device not readable) read as empty: a run record directory that denied
  listing passed its seal check with an unsealed file in it, the records
  directory of a set read as holding no earlier runs, and a destination
  that couldn't be listed was taken as empty and copied into. Every
  listing now confirms the directory was read: DIR's own exit code, and
  where DIR finds nothing a list-only robocopy whose counts must be
  nothing too (elevated, robocopy reads a directory that denies listing;
  DIR never does). One that can't be is a Run records failure, or a
  refusal of the directory at the prompt. A history, seal or log that
  can't be read is reported as such, never as empty or "doesn't match".
- The one-line notice for a window too small for the live display fits
  80 columns; at 80 columns, the width it names, the console split it
  mid-word.
- `/update` given alone (no mode or option) replaced the file and then
  started the updated script with the text `%update_arguments%` as its
  argument, which the updated script refused as an unknown option (exit
  1, nothing copied; the file had been updated). The released 2.7.0 does
  the same, so its `/update` alone ends that way once; the updated script
  then runs as usual. From 2.7.0, `/update` with any option hands over as
  it should, e.g. `/update /redraw 5` (5 s is the default interval).
- The help, the log header's Writes field and the README claimed that
  hashing can't be served from Windows' file cache because the copy is
  unbuffered (`robocopy /j`). That holds only when the run isn't
  elevated: backup mode (`/b`, every elevated run) leaves the evidence and
  custody files it copies in the cache, and the hash may read them from
  there. Each now says so by elevation. The run's own record is written
  back without backup mode and read from the drive either way.

### Changed
- The live display stands in for the console output where it runs: it
  starts before the header, so the header and the summary go to the log
  alone; its progress block has a RESULT row (pending until the verdict);
  at the end it shows the final result, the Record written row, the
  seal's SHA-256 and the log's location, and waits there at the pause;
  the console then goes back to the normal screen, where the result block
  and those lines are printed (a scrollback). The lists' headings say how
  many lines aren't shown. The display needs 80 x 24 (before: 80 x 23).
  The header's side-by-side form on the normal screen is gone (the
  display draws its own columns). A Ctrl+C at the closing pause prints
  what the display showed last and removes the run's working files from
  TEMP. The plain output is unchanged.
- A History row, under the Source and Destination sections: the runs of
  the history this run continues, oldest first, then "current"
  ("current (first copy)" on a first copy); a /check's row is left out
  unless it failed; on a console a run whose result wasn't PASS is red,
  and "current" once this run has failed. One line under the display's
  columns (the newest runs that fit, "..... -> " first when any is left
  out; at most 9), one run per line in the log, the plain output and the
  display's one-column form.
- The update check runs in the background while the prompts are answered
  (a second instance of the script asks github.com); its answer is read
  when the header is written, waiting up to 5 s for it, and a warning
  appears there and in the live display rather than before the prompts.
  `/update` still asks before the prompts, as it needs the answer first.
- The Copy row describes the copy from robocopy's own summary counts over
  the passes: "3 files copied, none failed", "nothing needed copying, 3
  files already there", "1 file couldn't be copied", with the exit codes
  in brackets. When a pass's summary couldn't be read, the row keeps the
  exit codes alone, as before.
- The listing made before the copy passes is of the source against the
  destination as it is, so the passes' totals, and the live display's
  "File n of m", count the files still to copy (before: every file of the
  source), and the listing runs before the header rather than under the
  display.
- Every program the script runs (robocopy, certutil, findstr, find, sort,
  fc, more, mode, attrib, chcp, ping, reg and the optional ones) is called
  by its full path under the Windows directory, resolved once at the
  start; a required one missing stops the run before anything is written
  ("Not found in the Windows directory ..."). Before, a bare name was
  looked up in the current directory and PATH, so a file of that name
  beside the script or on PATH would have run instead. The header's
  robocopy and certutil lines show the paths used, as before.
- Before a run record is sealed, every file the run must have written
  (the log, the hash records, the history; the source record on a first
  copy or restart; the relocation file on a move) is checked to be there
  with at least one line, and nothing else may be in the staged record
  (junk names aside). A missing, empty or unexpected file is a [FAIL] by
  name, the seal is incomplete and the record isn't written (staging
  kept), as when a record file can't be hashed.

## 2.7.0 - 2026-10-21

### Added
- `/nonforensic` gets the live display: the same screen as a forensic
  run's, its rows that have nothing to show reading NONE (Script, Run
  records, Record written; Metadata and Hash read NOT RUN when
  verification wasn't chosen, as the result block does). The copy's
  progress is read from a temporary robocopy output file in TEMP, written
  for the display alone and deleted at the end (by the watchdog after a
  Ctrl+C); nothing is kept. Robocopy's ETA lines stay with the plain
  output. The confirmation reads "a plain copy with its progress on
  screen" (was "with ETA progress").
- `/redraw <seconds>` (1 to 60; default 5): the live display's redraw
  interval and how often the copy's progress is read. A value that isn't
  a whole number in that range, or given twice, stops the run before
  anything is written. The log's header states the interval used
  ("redrawn every 5 s" in the Progress field).
- `/update` goes with any mode and option: the updated script is started
  with the mode and options this run was given (`/nonforensic`, `/check`,
  `/relocate`, `/source`, `/destination`, `/yes-to-all`, `/nopause`,
  `/redraw`), and with nothing to update this script carries on with
  them. The refusal "/update takes no other option" is gone; the
  one-mode refusal now reads "Only one of /nonforensic, /check and
  /relocate can be given."
- The live display colours the values a warning or notice is about, as
  its tag (WARN yellow, INFO cyan), in the environment cells and the
  side-by-side Source and Destination columns: the elevation (cyan), the
  time source and last sync when the clock can't be confirmed, the
  latest release when this script isn't it, the sleep settings, a
  volume whose file system is warned about (FAT32) or whose serial
  differs from the history's, the source set's directory when it was
  moved, a missing reference record, a non-empty `/nonforensic`
  destination, fragments recovered at the source's root. Console only;
  not with `NO_COLOR`, nor where the columns are one below the other.

### Changed
- After Ctrl+C (answered with Y) with the live display on, the watchdog
  acts by console host: in a Windows Terminal tab (`WT_SESSION` set) it
  switches the console back to the normal screen as before; otherwise
  (the classic console, and a script Windows opens in Windows Terminal as
  the default terminal) it leaves the display's last screen and writes
  its warning there, since leaving that screen closed a classic console
  window at the next key (2.6.0's known issue). The warning says where
  the header is.
- The live display's side-by-side Failures and Warnings lists (160
  columns and wider) start under their headings, with the spare rows
  blank at the bottom, as the stacked lists do.

### Fixed
- In the live display, at an odd window width, the Source and Destination
  columns' rows could reach the window's full width, so a value that
  filled the right column was cut with "..." (2.6.0: at 209 columns the
  D3 rule's text and the staged log's path). Each column is now half the
  width less one.

## 2.6.0 - 2026-10-21

Known issue (fixed in 2.7.0): in the classic console (conhost; not Windows
Terminal), after Ctrl+C (answered with Y) while the live display is on,
the window closes at the first key pressed in it. The warning saying what
the stop left and where the log is can be read until then.

### Added
- Options that answer the prompts, in any order with the modes: `/source
  "<path>"`, `/destination "<path>"` (a relocation's new location; not
  with `/check`), `/yes-to-all` (every question answered with its first
  choice: the help lists them; it never moves a set) and `/nopause`. A
  refused path stops the run before anything is written; a question no
  option answers is asked at the console as usual. Each answer given by
  `/yes-to-all` is echoed as a typed one is, and the log's header gains a
  "Confirmations" field saying whether questions were asked at the
  console or answered by it.
- In a copy run, when the destination is a new set on the source set's
  volume, a question: copy the set (Enter, or `copy`), or move it there
  (the word `relocate`, typed in full, which is the confirmation): the
  run is then a relocation, recorded as `/relocate` records it. An empty
  destination directory, or an empty evidence-named directory inside an
  otherwise empty one, is removed to make room for the move. Answer files
  that end before the question, and `/yes-to-all`, copy.
- The compare's fast path: when the destination's hash record is
  identical to the reference record byte for byte, every file is known to
  match and the row-by-row comparison is skipped, with a line in the log
  saying so; any difference, an `UNREADABLE` row in the reference, no
  rows, or a reference whose run record failed its seal runs the full
  comparison as before. The counts and the result are those the full
  comparison would give.

### Changed
- The live display is drawn on the console's second screen and laid out
  for the window at every redraw, so the window can be made larger or
  smaller at any time: the progress block always, with its Failures list
  before its Warnings list (side by side from 160 columns; one above the
  other sharing the rows two to one otherwise); above it, with rows to
  spare, the Source and Destination sections, then the environment in
  cells across the screen with short values; the rules and bars as wide
  as the window. The display always starts; under 80 x 23 it shows one
  line asking for a larger window until it has one. The header, the
  summary and the result block stay on the normal screen. A watchdog
  restores the normal screen when the run is stopped (Ctrl+C) while the
  display is on, with a warning saying what the stop left and where the
  log is. The 2.4.0 size check at the start and its note after the banner
  are gone. A bar's fill is computed from thousandths, so a set of a few
  TB no longer overflows it.
- An unknown option is named in the refusal ("Unknown option: /x"); a
  second mode, `/update` with another option, and `/check` with
  `/destination` each have their own refusal ("Too many options" is gone).

## 2.5.0 - 2026-10-20

### Added
- `/check`: verifies a set in place, without copying. The SOURCE prompt
  only (a set directory or its evidence directory; raw evidence is
  refused); every file is hashed and compared with the reference record,
  and the run records are checked against their seals and the history; a
  run record and a history row are written into the set, confirmed before
  anything else. The Copy and Metadata rows read NONE (nothing was copied
  or compared); a set with no reference record is refused.
- `/relocate`: moves a set to a new location on the same volume (one
  rename, nothing copied), confirmed, after the checks that read it where
  it is; then verifies it there as `/check` does and records the move: a
  history row with the old path as the source and the new as the
  destination, and a sealed `evidence-robocopy_<UTC>_relocation.txt` in
  the run record. Later copies then don't warn that the set was moved by
  other means. Refused: a target that exists, another volume, a network
  path, a target inside the set, raw evidence, the set this script runs
  from. A move that fails leaves the set where it was and the run stops.

### Changed
- Paths containing `%` are accepted everywhere: typed source and
  destination directories, an evidence directory's name, a drive's volume
  label, the script's own path. No path, record value or working file goes
  on a child command line any more (every listing is written to a file and
  read from it); the refusals at the prompts, in the set rules and at the
  start are gone.
- Links in the source are found by robocopy's own walk of it, which never
  follows a link: a junction loop no longer costs a walk to the path-length
  limit, and nothing inside a skipped link is listed again. A walk robocopy
  couldn't complete gives one warning.
- Long lines and long lists cost milliseconds, not seconds: a path of
  thousands of characters wraps at once, and the summary's warnings and
  failures lists are replayed from files written as the lines were found
  (tens of thousands of failures were listed for over an hour before).
  Output and records are unchanged.
- A run with no temporary directory (TEMP, TMP, LOCALAPPDATA\Temp) stops
  before the prompts rather than after them, with the same message.
- In the side-by-side header a name breaks after `_` or `-` rather than
  at a `.` that would leave a short extension (`log`) alone on a row.

### Fixed
- When the write-back's read-back had to retry a file (the destination
  removed or unreachable part-way), certutil's two retry notes were added
  to the sealed log after the seal was made, so the run record kept in
  TEMP no longer matched its own seal. Nothing is written into the log
  once it is sealed. In every release since 2.3.0.

## 2.4.1 - 2026-10-20

### Fixed
- In the side-by-side header, a name longer than its column (the run
  record's log, hash record and staging directory names; a long evidence
  directory name) was cut at whatever character filled the column. It now
  breaks after a `_`, `.` or `-` where it has one; only a part longer than
  the column is still cut. The log is unchanged.

## 2.4.0 - 2026-10-20

### Added
- An update check at the start of every run: one header-only request to
  the GitHub releases page (3 s limit) names the latest release, recorded
  in the header's "Latest release" field; a warning when this script is
  older than it, or newer than any published release. The script never
  updates itself. Offline, behind a proxy, or without `curl.exe`, the
  field reads "not checked" with the reason, a warning says so, and the
  run goes on.
- `/update`: downloads the latest release and its
  `evidence-robocopy.bat.sha256`, checks the download's SHA-256 against it
  and its version line, replaces this file in place and starts the updated
  script for a normal run; when there is nothing newer, says so and goes on
  with this script. Any failure (no download, a wrong hash, a file that
  can't be replaced) is a warning, nothing is replaced, and the run goes on.
  Nothing is recorded: records are for the evidence. Every release from
  2.4.0 on carries the `.sha256` asset.
- On a console 100 columns or wider, the header's Source and Destination
  sections are shown side by side, the same field on the same line
  (console only; the log keeps one column).
- WARN as a check status: the Script check reads WARN for a script newer
  than the previous run's, or a SHA-256 that couldn't be compared (no log
  in the previous record); the Run records check reads WARN when every
  record matches after the copy but the check before it raised a warning
  about the records (`.partial` directories, records outside a restarted
  history). A WARN never fails the run; the verdict and exit code are
  unchanged.
- The elevation notice is an `[INFO]` line, its tag coloured cyan, as every
  `[INFO]` tag now is where the layout puts a tag (console only).

### Changed
- The live display's Hash bars count bytes (100 KB units, with a fixed
  share per file) rather than files, so loose files of mixed sizes give a
  steadier estimate; the listings that feed them carry sizes.
- The live display's Run records row reads "waiting" until the check after
  the copy; the check before it reports through the warnings.
- While the live display is on, the "Script: checked against the previous
  run" section goes to the log only (the display's Script row shows the
  result); the plain output keeps it on the console.
- The live display needs a window of at least 23 rows and 80 columns: a
  smaller one, or one whose size can't be read, gets the plain output with
  a line saying why.
- The prompts' own refusals ("Directory not found.", "That is a file, not a
  directory.", the `%` refusal) leave a blank line before the question is
  asked again; a path that isn't a full path is now refused with a message
  too, rather than asked again silently.
- The README shows the tool through its demo and pictures (WebP) and no
  longer carries a text example of a run.

## 2.3.1 - 2026-10-20

### Changed
- The live display's bars show an estimate of the time left, in hours and
  minutes, from the average rate since that stage began (each copy pass
  on its own), in place of the time elapsed; "estimating" for the first
  minute and the first 1 %. The bars are two characters shorter to fit.
- The copy's detail line names the file by its path within the evidence
  directory, after the directory's own name (`EV03\EV03.E02`), rather than
  by the end of its source path.
- A display line too long for the console ends in "..." where it is cut
  (the summary holds it in full); the Run records row before the copy
  reads "checked before the copy; after it: waiting".
- The note on real-time antivirus scanning is now a warning, listed up
  front with the others and in the live display from its start. It is
  given when Microsoft Defender's real-time protection appears to be on:
  its engine is running and no setting that turns it off is found (Group
  Policy settings count only while Tamper Protection is off, as Defender
  ignores them otherwise). Best efforts: another antivirus gives none.
- Removed from the banner: the note on real-time scanning (above), and the
  reminder that a travelled copy of the script should match the published
  release (the Script check and the log's Script SHA-256 cover it).
  Removed before the source prompt: "The evidence directory is copied,
  under its own name, into a set directory."
- The Hash check's detail line for paths too long reads "paths too long:
  1 source, 1 destination", so it stays on one line.

### Fixed
- A set directory whose path is longer than about 170 characters put its
  custody files past 260 characters, which findstr, find and fc can't open
  by path: a copy from or to it failed (Run records FAIL), named as a
  history mismatch, and the source was hashed anew as the reference
  record. Custody files are now read through a byte-for-byte copy in TEMP.
- When an attribute carried over onto the destination evidence directory
  (Hidden, System, Read-only) couldn't be cleared (attrib doesn't reach a
  directory past 260 characters), the log said it was cleared and then
  warned that it wasn't. Each attribute is now reported as the directory
  has it after the attempt: cleared, or a warning.

## 2.3.0 - 2026-10-19

Known issue (in every release so far, fixed in 2.3.1): a set
directory whose path is longer than about 170 characters puts its custody
files past 260 characters, which cmd's tools can't open; a copy from or to
it fails (Run records FAIL, exit 1), but the failure is named as a history
mismatch and the source is hashed anew as the reference record. The
evidence files inside the set are not affected.

### Added
- A live display on the console while a forensic run works (Windows 10 or
  later, not the legacy console): each check of the result block with its
  status or a progress bar, the file being copied (with robocopy's
  percentage within each large file) or hashed, and the last warnings and
  failures, redrawn in place every 5 s. Console only: the log and every
  record are written as before. `EVIDENCE_ROBOCOPY_PLAIN`, set to anything,
  gives the previous console output instead, as `NO_COLOR` turns colour off.
- A log kept from a run aborted before its header now records the version,
  the Script SHA-256, the start time, host, user and the directories given.

### Changed
- The clock check goes by the time service's last synchronisation: a run
  warns when it is older than 7 days (`CLOCK_SYNC_MAX_AGE_HOURS`) or not
  known, and the header's "Last time sync" says how long ago it was. The
  time service starts and stops on demand and keeps no record of a sync
  from before it last started; that state was reported as "not
  synchronised" even shortly after the clock had been synchronised. The
  warning now reads "The clock's accuracy can't be confirmed (...)" with
  the reason.
- With the live display, robocopy's console output is discarded: its
  per-file lines no longer scroll on the console; its log is written as in
  a plain run. The header's Progress field says what the console showed.
  The large-file pass runs without `/np` (its Options line shows it), so
  its percentages can be shown live; they are left out of the log, each of
  its file lines cut at robocopy's first progress mark.
- The checks after the copy run in the result block's order: metadata,
  then the run records (the custody files are hashed first; that section is
  now titled "Run records: hashing the custody files ..."), then the SHA-256
  hashing and compare. Before, the evidence was hashed before the run
  records were checked.
- A copy pass with no file in its size class is skipped, with a line in the
  log saying so; the last pass always runs, so robocopy still creates every
  directory. On a set of 100,000 small files the large-file pass took about
  108 s to copy nothing.
- Robocopy's output is written into the log in one step when it holds no
  ERROR line (about 100 s less for a log of 100,000 lines); with ERROR
  lines it is rewritten line by line as before. The bytes are the same.

### Fixed
- A file whose full path was about 8,170 characters or longer was left out
  of both hash records without a word, so a run could PASS without
  verifying it (cmd skips a FOR /F iteration whose expanded command would
  pass 8,191 characters; in every release so far). A path of about 4,100
  characters or more emptied both hash records (sort's record limit) and
  the run failed with "Nothing was verified", naming no file. Now a file
  whose full path, on either side, is over 4,000 characters
  (`MAX_FILE_PATH_LENGTH`) is not hashed and fails the run by name (the
  first 200 characters of its path); every listing is read numbered, so a
  line cmd can't carry is refused by name too, and the files listed are
  counted against the files hashed or refused. The hash records' and the
  comparison's rows are counted after sorting, a run record's files
  against their listing, and robocopy's output lines against those
  written into the log: a shortfall fails the run.
- A file certutil couldn't read once was recorded UNREADABLE for good: in a
  first copy that is the set's reference record, and every later copy of
  the set fails on that file. It is now hashed again after 2 s, with both
  attempts noted in the log; a file that fails twice is UNREADABLE as before.
- A robocopy exit code outside robocopy's own range (a stopped or failed
  robocopy, e.g. -1073741510 after Ctrl+C) was decoded bit by bit into
  misleading lines ("Fatal error: nothing was copied ...", "Extra files
  ..."); it now reads "Robocopy ended abnormally (exit code n)". Such a
  code also fails the Copy check, and makes the metadata check and a file
  listing incomplete, whatever its bits: before, a negative code let a
  listing count as complete, and a code without the failure bits let the
  Copy check pass (the hash check still failed the run).

## 2.2.1 - 2026-10-18

Known issue (in every release so far, fixed in 2.3.0): a file whose full
path is about 8,170 characters or longer is left out of both hash records
without any failure, so a run can PASS without verifying it; a path of
about 4,100 to 8,170 characters empties both hash records and the run
fails with "Nothing was verified".

### Changed
- The closing lines give the log's file name, then its directory on a line
  of its own, so an 80-column console doesn't split the path.

### Fixed
- Hashing is back to 2.1.1's speed, slightly faster: the per-file progress
  line on screen is written directly when it fits.
- On screen, colour marks statuses only: PASS, FAIL, NOT RUN, `[FAIL]` or
  `[WARN]` in a file name stay plain. The summary's Reference record shows
  a failed seal check in red, like every other status.

## 2.2.0 - 2026-10-17

Known issues (fixed in 2.2.1): hashing many small files is about 14 %
slower than in 2.1.1 (the per-file progress line on screen). On screen,
PASS, FAIL, NOT RUN, `[FAIL]` or `[WARN]` in a file name can be coloured as
if it were a status; the words, the log and the records are not affected.

### Added
- Console colour where the console supports it: PASS green, WARN yellow,
  FAIL red, the verdict bold; never in the log or records. `NO_COLOR` turns
  it off.
- A "Record written" line in the result block on screen, after the run
  record is written back; a record that wasn't written in full makes the
  run FAIL.

### Changed
- Lines the script writes itself keep within 79 characters, broken at
  spaces with a hanging indent; hashes and long paths stay whole. A hash
  that doesn't fit where a field continues starts at column 5 instead, so
  an 80-column console doesn't split it. The help and the notices before
  the copy continue indented too; the help lists the exit codes one per
  line.
- Sections open with a rule and a title named after the check they belong
  to (Script, Copy, Metadata, Run records, Hash (SHA-256), Record written).
- The summary ends with a result block: the verdict, each check, a pointer
  to the section and list that explain anything not passed, and the
  warning and failure counts. Warnings, failures and the closing sentence
  come before it; on screen it is the last thing shown, before the seal's
  SHA-256 and the log's location, and its counts include the warnings and
  failures of writing the record back.
- When the record couldn't be sealed or written back, the closing lines say
  that it is kept in TEMP, not in the destination, and give its seal's
  SHA-256 without asking for it to be recorded as the set's record (before,
  they read as for a completed record).
- The Hash check leads with the reason when nothing was verified (the
  reference record lists no files), and points to Run records when the
  reference can't be relied on.
- The Hash check's counts are listed one per line.
- The seal SHA-256 of the reference record, of each run record and of the
  previous run is shown on its own line.
- An aborted run ends with a result block naming the reason.
- The run records are checked before the copy as fully as after it, on the
  set whose history the copy continues (every run record against its seal
  too); anything found is a header warning. One checker now does the check
  before the copy, the warnings and the check after it.
- Run records findings are worded the same before and after the copy; a run
  record's sealed history is compared with "the history this run
  continues". Warnings about the Run records check made before the copy
  all end "will fail".
- A warning already listed isn't listed again.
- The summary's Script copy line reads FAIL, not FAILED, when no verified
  copy was placed.

### Fixed
- A history row whose run cell isn't a run's UTC time is a Run records
  failure; it was used as a directory name.

## 2.1.1 - 2026-10-16

### Added
- A warning when a volume's file system can't be read (e.g. the system
  volume when not elevated): times are then compared exactly, so a FAT or
  exFAT volume could fail the metadata check.

### Changed
- The header's Warnings section says that findings made after the copy
  (such as links not copied) are in the summary.
- The summary lists the checks in the order they run: Script, Copy,
  Metadata, Run records, Hash (SHA-256); the closing sentence names failed
  checks in that order. "Copy (robocopy)" is now "Copy".
- An aborted run shows its reason once; a second custody pass with extra
  items in the destination refers to the first one's explanation.

### Fixed
- A file planted in a run record under a name with a `!` that reduces to an
  ignored name (e.g. `!._x`, `desk!top.ini`) was not checked against the
  seal, so the Run records check could pass with an unsealed file present.
- A seal line naming a file with a `!` was read without it, so that file
  was reported missing.
- A drive-root first copy from a volume whose label holds a `!` named the
  set without it.

## 2.1.0 - 2026-10-16

Known issue (fixed in 2.1.1): a file planted in a run record under a name
with a `!` that reduces to an ignored name (e.g. `!._x`, `desk!top.ini`) is
not checked against the seal, so the Run records check can pass with an
unsealed file present. It needs a deliberate plant; evidence files and their
hashes are not affected.

### Changed
- Source and destination paths containing `%` are refused at the prompt;
  a drive-root first copy whose volume label contains `%` is named after
  the volume serial instead.
- A file in the evidence directory that the reference record doesn't list
  (added since) now fails a forensic run; it was a warning.
- A run record that couldn't be sealed completely now fails the run, and
  none of it is written to the destination; it was a console warning. The
  history the run continued is written there unchanged, as when the
  write-back fails.
- The Location check warns when it can't be made because the source set's
  history can't be used; it was skipped silently.
- A confirmed rerun or update no longer warns that the destination wasn't
  empty (the header records it).
- Metadata is compared to 2 s when a network share is involved (robocopy's
  /fft), as it is for FAT and exFAT.
- Run records that predate a restarted history are listed in one warning.
- The banner says to check a travelled copy of the script against the
  published release.

### Fixed
- A file whose name ends in a dot or space (e.g. `report.` beside `report`)
  was hashed under the name Windows normalises it to: the other file's hash,
  so a changed copy could pass. Files are now hashed through the
  extended-length path form, which also verifies paths over 260 characters
  (previously UNREADABLE) and names such as `nul`.
- With a `!` in the destination path, a file added to a sealed run record
  went unreported (the path lost its `!` and the check skipped it). Run
  record files are now listed with delayed expansion off, and a file whose
  place in a run record can't be worked out fails the check.
- A history edited by hand or crafted with a `"` in a cell could run a
  command while being read. History cells and the Script SHA-256 read from
  a log are now treated as data only.
- A `!` in an evidence directory's name was dropped from its copy's name.
- An evidence directory name containing `%` inside a set is refused, like
  typed paths; so is a script path containing `%`.
- On a rerun, a source whose history was unusable restarted the history and
  listed the destination's good run records as outside it; the
  destination's history is now continued, and the copy fails for the
  source's problem.
- Every row of the reference record must now be matched or reported, or
  the Hash check fails; an "unknown" volume serial is no longer compared in
  the location check (a warning says so); a run record listed without a
  seal by a history restart is no longer reported as changed when it still
  has none.
- An evidence file name containing `%NAME%` for a defined variable (e.g.
  `x %OS% y.txt`) was hashed under the expanded name: UNREADABLE, or the
  hash of another file with that name, which could let a changed copy pass.
  Hashing no longer passes file names through a child command line (the
  known issue of 2.0.1 and earlier).
- A set on a network path (UNC or a mapped drive) was refused as a source
  or rerun destination: there, Windows reports a file as a directory when
  asked with a trailing `\`, so the history and the script copy counted as
  evidence directories. Directories are now told by their attributes.
- With the console input closed, a source refused by the set rules after
  Enter (the script's directory) was asked again forever; answers refused
  by the set rules now count towards the prompt's attempts limit.
- A link inside a link that wasn't copied could be listed again as a
  separate warning.
- Wording: the Script check names a previous log that holds no valid Script
  SHA-256 instead of calling it a different SHA-256; /nonforensic compare
  lines say "the source", not "the reference record".
- Wording: the `.partial` line in the Run records log carries "[WARN]"; the
  warning for a run record outside a restarted history now says "its seal
  file still has the SHA-256 listed for it (its files are checked against
  that seal separately)".

## 2.0.1 - 2026-10-16

Known issue (in every release so far, fixed in the next): an evidence file
whose name contains `%NAME%` for a defined environment variable (e.g.
`x %OS% y.txt`) is hashed under the expanded name. It is reported
UNREADABLE (the copy fails) or, if a file with the expanded name exists in
the same directory, gets that file's hash, so a changed copy could pass.

### Added
- A junction or symbolic link in the source that isn't copied (robocopy
  `/xj`) is listed as a warning.

### Fixed
- A set whose records directory held only an interrupted write-back
  (`<run>.partial`) was treated as having run records but no history, so
  copying it on always failed; it now counts as having no earlier runs, with
  the `.partial` warned about up front.
- A first copy from a drive root always failed ("Could not create the
  destination set directory"): the volume label wasn't read.
- Logs of runs with a robocopy ERROR had CR CR LF line endings after the
  error text; records are CRLF throughout again.
- Answers piped to the prompts were lost: `chcp` and `fsutil` no longer
  read the console input.
- "Row n of the history" in Run records messages was one too high.
- An empty evidence directory failed without listing the reason with the
  failures.
- `/nonforensic` header: the script's SHA-256 is shown, and the Writes line
  no longer mentions custody records.
- A leftover `.partial` run record is listed once in the summary warnings,
  not twice.
- Wording: "S1" in the help, capitalised failure lines, the abort for
  unrelated histories, robocopy's ERROR times labelled as local, the
  custody-pass note on extra items, a run record lost with its drive (said
  "nothing is there" when the drive couldn't be read), the Metadata result
  when there were no files to compare, the history fallback warning (read as
  if the source's history were replaced), and the volume line's "no
  label.;".

## 2.0.0 - 2026-10-15

Changes the contract: how sets are laid out, the records and their names,
and `/nonforensic`. Records made by 1.5.x and earlier aren't read: a 1.x set
(the script beside the evidence files) is refused, and without the script it
is copied as raw evidence, starting a new reference record.

### Added
- Set and evidence directories: the evidence is copied as one directory,
  under its own name, into a set directory that also holds the custody files
  (script, history, records directory). Rules S1-S4 (source) and D1-D4
  (destination) decide which set is copied and where it goes; sets are never
  mixed.
- Run records: each run writes its log, hash CSVs (evidence, and custody
  files separately) and history into
  `evidence-robocopy-records\<run UTC>\`, sealed, written as `.partial` and
  renamed once read back.
- History: one row per run (`evidence-robocopy-history.csv`), sealed in
  every run record; each run fills in the previous run's seal SHA-256. Every
  copy checks every run record against its seal and the history (new "Run
  records" check). A history beside the evidence that is missing or doesn't
  match is set aside for the newest sealed history, if that matches, and
  the copy fails.
- Script check against the previous run: newer version warns; older
  version, or the same version with a different SHA-256, fails.
- Location check: a source set moved or copied by other means since the run
  that made it is flagged.

### Changed
- Records are UTF-8 (console switched to code page 65001 for the run) with
  CRLF line endings; every CSV cell is quoted; files are named
  `evidence-robocopy_<UTC>...`.
- A forensic run stops if no UTC time can be read.
- `/nonforensic` is a plain copy utility: ETA progress, no log, no records,
  optional verification shown on screen only, no default source.
- Evidence counts never include custody files.
- The script copy beside the evidence is the script that ran, unless the
  source set's copy is a newer version; never copied and then overwritten.
- If the run record can't be written to the destination, the exit code is
  FAIL (the files stay in TEMP).
- The destination must be an existing directory, in both modes.
- "Directory" replaces "folder" in all output and documentation.
- Help text no longer says what kinds of files it copies.

### Fixed
- Names outside the console's old code page are hashed and logged
  correctly (were UNREADABLE, so the copy failed).

## 1.5.2 - 2026-10-14

### Changed
- In ETA mode (`/nonforensic`, no log) the script no longer places a copy
  of itself in the destination: the copy carries no custody record for it
  to travel with.

### Fixed
- The end-of-run list of warnings and failures was shown on screen only.
  It is now part of the summary, in the log too: warnings that didn't fail
  the run just above the overall result, everything that failed it just
  below.

## 1.5.1 - 2026-10-14

### Changed
- Script rewritten for review: full-word names that match what each
  variable holds or each function does, one meaning per variable, inputs
  passed as parameters, forensic defaults set visibly in MAIN, no clever
  constructs. CONFIG tables renamed accordingly (see README, Extending).
  Output unchanged, except that an empty reference record now says so.

## 1.5.0 - 2026-10-14

### Added
- A reference record carried with the evidence is checked against its own
  run's seal before use: changed, unlisted or unhashable fails the hash
  verification; no seal is a warning. The seal's SHA-256 is logged.

### Changed
- Small files are copied unbuffered too (`/j`), and the log, CSVs, seal and
  script copy are staged in TEMP, then written to the destination
  unbuffered and read back: verification reads every file from the drive,
  not from the Windows cache. Slower on many small files.
- User (with SID) and host are read from `whoami` and `hostname` instead of
  environment variables.
- Help and header describe evidence of any kind and both checks; the
  antivirus banner line states its effect on the copy.
- Summary: the overall result and exit code, with the copy, metadata and
  hash checks beneath it in the order they run, and a closing line stating
  what it covers. The no-seal warning is shown up front.

### Fixed
- The hashing progress counter's total was one too high (it counted a
  blank line in robocopy's listing).

## 1.4.0 - 2026-10-14

### Added
- `/nonforensic`: asks whether to keep a log and whether to verify, each
  with a confirmation, as before. Any other argument stops the run.
- The script travels with the evidence: Enter at the source prompt picks
  the script's folder; run from elsewhere, it places a verified
  copy of itself beside the logs. Script copies at a root are custody
  records, not evidence.

### Changed
- Forensic mode is the default: a log file is kept and every file is
  verified without asking; only the source and destination are prompted.
  The log header records the mode.
- Summary names each check (Hash (SHA-256), Metadata) and is grouped;
  shorter path prompts with the default path shown above the prompt;
  licence in the banner.

### Fixed
- A robocopy pass that copied nothing (exit code 0) is reported as "No files
  were copied in this pass", not as the destination already matching.

## 1.3.1 - 2026-10-13

### Changed
- The OS is named by product, edition and release (e.g. "Microsoft Windows
  11 Pro 25H2"), without the build.
- A source without a hash record is reported neutrally, with a warning,
  instead of being described as a first copy.
- Clearer log: source and destination hashing have their own headings;
  tidier clock and metadata wording.

## 1.3.0 - 2026-10-12

### Added
- At a drive root, more volume housekeeping is skipped: older Windows
  recycle bins, macOS and Linux trash, index and metadata folders, and root
  files such as `.DS_Store`, `._*` and `Thumbs.db`. Only items actually
  present are excluded, by exact path, and the log lists each one.
- Warning when a drive root holds recovered fragments (`FOUND.nnn`,
  `LOST.DIR`); they are copied as contents.

## 1.2.2 - 2026-10-12

### Fixed
- The summary reports the SHA-256 comparison and the metadata check
  separately, and a FAIL names the check that failed.
- Temporary files fall back to TMP or LOCALAPPDATA\Temp, never the
  destination, if TEMP is unset.
- The hashing progress total no longer counts this run's own files.

## 1.2.1 - 2026-10-12

### Added
- Metadata check after the copy: robocopy compares every source file with
  its copy (list-only); a differing size or last-modified time, or a file
  not copied, fails verification. Times to 2 s where FAT/exFAT is involved.

### Changed
- Scope: evidence of any kind, with E01/EWF image sets first and loose
  files (e.g. eDiscovery collections) supported.

## 1.2.0 - 2026-10-12

### Added
- Reference record: the source's oldest source hash record, or on a first
  copy a new one made from the source. Every copy is checked against it.
- Seal: `robocopy_<UTC>.sha256` holds the SHA-256 of the run's log and CSVs;
  its own SHA-256 is shown for chain-of-custody notes.
- Log header in sections (warnings, environment, source, destination), with
  the Windows name and release, and the time source and last sync. All
  pre-copy warnings (sleep, lid, clock, file system, non-empty destination)
  are listed together at the top and repeated in the summary.

### Changed
- Verification hashes the destination against the reference record; the
  source is hashed only on the first copy. The summary states what the
  result covers.
- Exact byte sizes in the log (`/bytes`). A failed file is retried once
  after 2 s (was twice, 5 s apart).
- ETA mode (no log) and declining verification must each be confirmed,
  and are marked as not for evidence.

## 1.1.1 - 2026-10-12

### Fixed
- `$RECYCLE.BIN` and `System Volume Information` are skipped only when the
  source or destination is a drive root. In a folder (or on a UNC path) they
  are evidence content and are copied.

## 1.1.0 - 2026-10-12

### Fixed
- Verification compares every file by relative path, including Hidden and
  System files and awkward names (`!` `%` `&`, spaces). Unhashable files are
  reported as UNREADABLE, never as a match; zero-byte files hash correctly.
- Robocopy's exit code is checked. Each run ends with PASS / FAIL /
  UNVERIFIED and exit code 0 / 1 / 2.
- Output names use UTC (`robocopy_YYYYMMDDTHHMMSSZ.*`) without needing wmic.
  The small-file pass uses half the logical processors, as intended.

### Changed
- Attributes are copied (`/copy:DAT /dcopy:DAT`, `/A-:SH` removed), empty
  folders too (`/e`); junctions are not followed (`/xj`); failed files are
  retried. Only the destination folder's own carried-over attributes are
  cleared.
- Log header records script hash, host, user, volumes, power settings and
  options. The log is kept in `%TEMP%` until the end of the run.
- Paths are normalised and checked for overlap. A non-empty destination
  must be confirmed. Warnings for sleep settings and FAT destinations.

## 1.0.3 - 2025-06-05

### Added
- Optional SHA-256 verification after the copy: `certutil` hashes every file
  in source and destination into `robocopy_<timestamp>_hashes_source.csv` and
  `..._hashes_destination.csv` (written to the destination). The two CSVs are
  then hashed and compared, and the result shown on screen.

### Changed
- Both passes append to a single `robocopy_<timestamp>.log` (`/log+`), replacing
  the separate `_large_files` / `_small_files` logs.

## 1.0.2 - 2024-10-14

### Fixed
- Small-file pass passed an empty `/mt:` value (undefined `num_threads`,
  introduced in 1.0.1). It now uses the logical processor count. Note: it uses
  all of them, not half as the comment says.

### Changed
- `::` comments moved out of parenthesised blocks.

## 1.0.1 - 2024-09-26

### Added
- Choice between a log file (`/np /tee /log`) or on-screen ETA and percentage
  (`/eta`, no log file).

### Changed
- The large/small menu is replaced by two automatic passes split at 100 MiB:
  files of 100 MiB or more with `/j /mt:1`, smaller files multithreaded.
  Each pass writes its own log (`_large_files`, `_small_files`).
- Reminder to disable AV real-time scanning is now always shown at start.

## 1.0.0 - 2024-09-26

### Added
- Menu to choose between large files (`/j`, `/mt:1`) and small files (`/mt:` at
  half the logical processor count, plus a reminder to disable AV real-time
  scanning).
- Excludes `$RECYCLE.BIN` and `System Volume Information` at the source drive
  root, so copying a whole evidence drive no longer copies its recycle bin.
- `/A-:SH` (clear Hidden and System on copied files), to stop the destination
  folder from ending up hidden when the source is a drive root.

### Changed
- One robocopy command line built from the admin check and menu choice,
  instead of two hard-coded variants.
- Source and destination are quoted with a trailing space, so that a trailing
  backslash (e.g. `E:\`) does not escape the closing quote.

## 0.9.0 - 2024-09-19

### Added
- Interactive prompts for source and destination.
- Robocopy tuned for large evidence files (E01, VMs): `/s /copy:DT /dcopy:DT
  /r:0 /w:0 /mt:1 /j /x /v /ts /fp /tee /np`, logging to
  `robocopy_<timestamp>.log` in the destination.
- Backup mode (`/b`) when running elevated (detected with `fsutil dirty query`).
