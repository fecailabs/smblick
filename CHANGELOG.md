# Changelog

## 0.1.0

Initial release.

- NetBIOS session service framing (length prefix codec, session request
  builder) with exact byte vector tests.
- SMB2 header codec and NEGOTIATE limited to dialect 2.0.2 with signing flag
  and server GUID parsing.
- NTLMSSP message builders: NEGOTIATE (type 1), CHALLENGE (type 2) parser,
  anonymous and NTLMv2 AUTHENTICATE (type 3), pure Go MD4 validated against
  RFC 1320 vectors and the MS-NLMP NTOWFv1 example.
- Session layer: dial, negotiate, challenge based setup, tree connect,
  create, find, close, logoff and disconnect.
- `nullcheck` mode: anonymous or credentialed session verdict with dialect
  and signing report.
- `shares` mode: concurrent TREE CONNECT probing of a wordlist with ACCESS vs
  DENIED verdicts per share.
- `list` mode: CREATE plus FIND (FileDirectoryInformation) first page listing
  capped at 64 entries.
- Plain and `--json` reporting, `-o` report files, `-q`, `-nc`, `-t`,
  `-version`.
- Deterministic offline test suite including scripted fake SMB2 server flows
  for accepted and denied sessions.
