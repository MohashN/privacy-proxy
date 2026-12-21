# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.10] - 2026-12-21

### Fixed

- **A long decimal in a list of long decimals no longer refuses as a card.** Code
  and its output print points and colours as full floats, such as
  `(211.53018918534056, 0.13388753336198864)`, and the digits after a point pass
  the Luhn check about one time in ten. A card match that is the whole fraction of
  a decimal now passes when another decimal with at least eight digits after its
  point sits right before or after it, with only list punctuation (a comma,
  semicolon, space, bracket or parenthesis) between them. `1.<card>` alone, beside
  a short decimal, or after another word is still refused.

## [0.1.9] - 2026-12-20

### Fixed

- **A number below one no longer refuses as a personnummer.** A constant such as
  `0.2309699292` (a colour-space matrix entry) holds ten digits that form a
  coordination number with a valid check digit, and refused every later turn of a
  session that wrote it. A personnummer match that is the whole fraction of
  `0.<digits>`, with no digit or `.` before the `0`, now passes; `1.<digits>`,
  `10.<digits>` and `0.<six digits>-<four>` are still refused.

## [0.1.8] - 2026-12-20

### Fixed

- **A git diff's `index` line no longer refuses as a card.** A blob id that is all
  digits, with the file mode after it (`index d49991e4..45289329 100644`), passes
  the Luhn check about one time in ten, and refused every later turn of a session
  that had read the diff. A card match that lies in an `index <ids>..<id>[ <mode>]`
  line, the whole line in that shape, now passes.

## [0.1.7] - 2026-12-14

### Fixed

- **One slow PDF extraction no longer refuses that PDF until a restart.** A
  `PDF_TOO_SLOW` verdict is no longer cached: the next request carrying the PDF
  reads it again. Before, one stalled extraction of a PDF that normally takes
  0.25 s refused every later turn that resent it.

### Changed

- **A PDF has 10 s to extract, up from 2 s**, so a stalled moment passes on the
  first try. The whole request's check still has 10 s.

## [0.1.6] - 2026-11-29

### Fixed

- **A list of numbers in any order no longer refuses as a card.** When a
  card-shaped match sits in a chain of 8 or more groups of at most five digits
  (`… 1418 1420 204 291 305 494 …`, a list sorted as text or not sorted at all),
  it passes. A card on its own, with its CVV, or with its expiry and CVV
  (`4111 1111 1111 1111 12 26 123`) still refuses, as does one written run
  together. A card in groups next to four or more other short numbers now passes.

## [0.1.5] - 2026-11-28

### Fixed

- **A git sha or a UUID no longer refuses as a national ID.** Digits glued to
  a hex letter inside a run of 16 or more hex characters ("d3fc73812206542d77…"),
  or inside a UUID that holds a letter, are no longer read as a personnummer or
  any other national ID. A number written alone, with a dash, between spaces or
  punctuation, or glued to a word that isn't all hex ("id3812206542") still
  refuses.

## [0.1.4] - 2026-11-28

### Fixed

- **A list of issue numbers followed by `2>&1` no longer refuses as a card.**
  When the number after a list has one or two digits and no more digits are
  joined to it ("… 1396 1397 2>&1", "… 1397 12 >x"), the list passes: no card
  ends in a group that short. A longer number after the list, or one joined to
  more digits, still refuses, and so does any number before the list.

## [0.1.3] - 2026-11-27

### Fixed

- **A list of issue numbers with gaps no longer refuses as a card.** Four spaced
  four-digit numbers that strictly ascend, the last at most 64 above the first
  ("1326 1327 1328 1331"), pass; before, only numbers ascending by one did. A
  longer list passes when every four in a row do, and as before only when no
  other number adjoins it. Accepted: a card whose four spaced groups ascend
  within 64 passes, about one random card in tens of millions. Descending,
  repeated and far-apart groups are still refused.

## [0.1.2] - 2026-11-23

### Fixed

- **A list of four issue numbers no longer refuses as a card.** Four or more
  consecutive four-digit numbers with one space between them ("4003 4004 4005
  4006") pass, as long as no other number adjoins the list and
  it is at most about a hundred long. Accepted: a card whose
  four spaced groups ascend by one passes. Dashed, dotted and run-together forms
  are still refused.

## [0.1.1] - 2026-11-20

### Fixed

- **GitHub ids no longer refuse as personnummer.** A number that reads as a
  personnummer is let through where only a GitHub id goes: after a JSON `"id":` or
  `"<name>_id":` key, or right after `issuecomment-`, `/runs/`, `/jobs/`,
  `#pullrequestreview-`, `#discussion_r` or `#<number>/`. Accepted: a real
  personnummer stored as a number under such a key passes. Anywhere else, in a
  string value, or under another key, it is still refused.

## [0.1.0] - 2026-11-17

### Added

- **Policy file.** One YAML file, named by `POLICY_PATH`, sets each Detector
  (`national_id`, `phone`, `card`, `iban`, `deny_list`) to `refuse`, `mask` or `off`.
  With no file, every Detector is on and refuses. A file the proxy can't use stops
  startup with a message naming the key, never a value.
- **Phone Detector.** Phone numbers written with a `+` are read for every country
  and, for each region listed under `phone.regions`, in that country's national
  format. By default (`match: grouped`) a number counts only when written with a `+`
  or a separator, never as a bare run of digits; `match: valid` reads any valid
  number.
- **National ID Detectors per country.** Validated ID numbers for 16 countries (SE,
  FI, DE, GB, US, PL, ES, IT, CA, AU, IN, KR, TH, TR, ZA, NG), chosen with
  `national_id.countries`. SE, FI, ES, IT and ZA are on by default.
- **Masking on the API lane.** With `action: mask`, a request carrying only hits of
  masked Detectors goes on with each hit replaced by a Placeholder such as
  `<PHONE_NUMBER_1>`, and the reply keeps the Placeholder. The masked body is checked
  again before it is sent. The Subscription lane refuses instead, and startup says
  so. The log line of a masked request carries `masked: true`.
- A startup line listing the Detectors that are on.
- Apache-2.0 licence, a public README with the threat model and a quickstart,
  `SECURITY.md`, `CONTRIBUTING.md` and this changelog.

### Changed

- **A default install now refuses more.** With no Policy file, a request carrying a
  phone number written with a `+`, or a valid Finnish, Spanish, Italian or South
  African ID, is refused, where before only Swedish personnummer, card numbers,
  IBANs and Deny-list entries were. To narrow it, set `phone: {action: off}` or
  `national_id: {countries: [SE]}` in a Policy file.
- **The Deny-list is optional.** With `DENYLIST_PATH` unset the proxy starts with no
  Deny-list and says so, where before it did not start. A path that is set but
  empty or unreadable still stops startup.
- `docker-compose.example.yml` starts with no other files: the Policy file, the
  Deny-list and the proxy keys are each switched on by their own variable and read
  from a `config` directory beside it. `PRIVACY_PROXY_IMAGE` picks the image.
