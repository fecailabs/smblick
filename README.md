# smblick

SMB2 null session prober and share enumerator speaking raw SMB2 over TCP.
Hand-rolled protocol implementation with zero third-party dependencies, built
for authorised network security assessments.

## Features

- NetBIOS session service framing: RFC 1002 length prefix codec and session
  request builder (used automatically on port 139, direct hosting on 445).
- SMB2 NEGOTIATE restricted to dialect 2.0.2, parsing the server dialect,
  signing flags, server GUID and max sizes.
- SESSION SETUP: NTLMSSP NEGOTIATE (type 1) in the first request, then either
  an anonymous AUTHENTICATE (type 3, anonymous flag, empty responses per
  MS-NLMP) or an NTLMv2 AUTHENTICATE for supplied credentials. The challenge
  round trip (STATUS_MORE_PROCESSING_REQUIRED) is handled and the verdict is
  reported as accepted or denied with the exact NT status.
- TREE CONNECT probing per candidate share name: ACCESS vs DENIED per entry,
  with a worker pool for concurrent probes.
- Directory listing: SMB2 CREATE with FILE_DIRECTORY_FILE followed by
  QUERY_DIRECTORY (FIND, FileDirectoryInformation level), returning the first
  page capped at 64 entries with name, directory flag and size.
- Plain text output with optional colors, or `--json` machine readable output,
  optionally mirrored to a report file with `-o`.

The SMB2 header, negotiate, session setup, tree connect, create and find
codecs are byte-exact tested; NTLM message builders are tested against
vectors from [MS-NLMP] and the MD4 core against the RFC 1320 test suite.
End-to-end accepted and denied flows run against a scripted fake SMB2 server
on TCP loopback, so the whole suite is deterministic and offline.

## Limitations

- SMB 2.0.2 only. No SMB1, no 2.1+/3.x dialect features.
- No message signing. smblick never signs requests; servers that require
  signing will reject the session (the negotiated signing flags are reported).
- No session encryption or sealing.
- No DCERPC: share enumeration via SRVSVC NetShareEnumAll over
  `\PIPE\srvsvc` is out of scope. Shares are probed by TREE CONNECT against a
  wordlist, so shares not in the list are never seen.
- FIND returns the first page only, capped at 64 entries; there is no
  continuation for larger directories.
- Credentialed authentication is NTLMv2 only (no NTLMv1, no LM, no Kerberos).
- No compound requests, no credit management beyond the single credit used
  per request, no multichannel.

## Install

```bash
go install github.com/fecailabs/smblick@latest
```

or build from a checkout:

```bash
git clone https://github.com/fecailabs/smblick
cd smblick
go build
```

Requires Go 1.23 or newer. No third-party modules are downloaded.

## Usage

```bash
smblick nullcheck --host 10.0.0.5
smblick shares --host 10.0.0.5 -s shares.txt -c 8
smblick list --host 10.0.0.5 -s C$ -d Users
smblick nullcheck --host 10.0.0.5 --json -o report.json
smblick nullcheck --host 10.0.0.5 -D corp -u backup -p 's3cret'
```

Sample text output of `nullcheck`:

```
target 10.0.0.5:445 auth anonymous
negotiated dialect 2.0.2 signing enabled
verdict ACCEPTED (STATUS_SUCCESS) null session
```

Sample text output of `shares`:

```
SHARE          VERDICT  STATUS
IPC$           ACCESS   STATUS_SUCCESS
ADMIN$         DENIED   STATUS_ACCESS_DENIED
summary 1 accessible 1 denied 0 errors
```

### Modes

- `nullcheck --host H` - negotiate and session setup against the host,
  reporting whether the account (anonymous by default) is accepted.
- `shares --host H -s shares.txt -c 8` - tree connect every share in the
  wordlist and report ACCESS vs DENIED per share. Without `-s` a builtin list
  of common names is used: `IPC$ ADMIN$ C$ SYSVOL NETLOGON public data backup
  shared`. Wordlist lines are one share per line; blank lines and `#`
  comments are ignored.
- `list --host H -s C$ -d "Users"` - connect, tree connect the share, open
  the directory and print the first FIND page.

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--host H` | none | Target host or address, required. |
| `--port N` | `445` | Target TCP port (139 switches to NetBIOS session request). |
| `-s VALUE` | builtin list | `shares` mode: wordlist file. `list` mode: share name. |
| `-d PATH` | share root | `list` mode directory path. |
| `-c N` | `8` | `shares` mode concurrent workers, one SMB session each. |
| `-D DOMAIN` | empty | Account domain for NTLMv2. |
| `-u USER` | empty | Account user. Empty user and password means anonymous. |
| `-p PASS` | empty | Account password for NTLMv2. |
| `-t SECONDS` | `10` | Network read/write timeout. |
| `--json` | off | Machine readable JSON report on stdout. |
| `-o FILE` | none | Additionally write the report to this file. |
| `-q` | off | Quiet: suppress the banner. |
| `-nc` | off | Disable colors (colors are off for non-terminal stdout too). |
| `-version` | - | Print the version and exit. |

### Exit codes

- `0` the command ran; verdicts are data, denied sessions still exit 0.
- `1` runtime failure: transport error, denied setup in `list`, or a `shares`
  scan where nothing was assessable.
- `2` usage error: unknown mode, missing `--host`, bad flags.

## Scope

smblick is for authorised security testing and research only. Use it solely
against systems you own or have explicit written permission to assess. You
are responsible for complying with all applicable laws and regulations.

## Development

```bash
gofmt -l .
go vet ./...
go test ./...
```

All three must be clean before any commit; CI enforces the same plus
govulncheck.

## License

MIT, see [LICENSE](LICENSE).
