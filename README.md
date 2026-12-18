<p align="center">
  <img src="https://raw.githubusercontent.com/ydentifi/go/main/.assets/ydentifi-logo.png" alt="Ydentifi" width="120">
</p>

<h1 align="center">Ydentifi Go Client</h1>

<p align="center">
  <a href="https://pkg.go.dev/github.com/ydentifi/go"><img src="https://img.shields.io/badge/godoc-reference-1BA1C0?style=flat-square" alt="Go Reference"></a>
  <a href="https://go.dev"><img src="https://img.shields.io/badge/go-1.26.12%2B-1BA1C0?style=flat-square" alt="Go Version"></a>
  <a href="https://github.com/ydentifi/go/releases"><img src="https://img.shields.io/badge/release-v0.2.1-1BA1C0?style=flat-square" alt="Release"></a>
  <a href="#security"><img src="https://img.shields.io/badge/security-scanned%2017%20Dec%202026-2EA043?style=flat-square" alt="Security: scanned 17 Dec 2026"></a>
  <a href="https://ydentifi.io"><img src="https://img.shields.io/badge/ydentifi-identity%20server-1BA1C0?style=flat-square" alt="Ydentifi"></a>
</p>

The Go client for the [Ydentifi](https://ydentifi.io) identity server. A relying party uses it to create anonymous users, to enroll their phones, and to ask them to approve sign-ins and actions. It speaks gRPC over mutual TLS.

```bash
go get github.com/ydentifi/go
```

Go 1.26.12 or later is required. The module path ends in `/go`; the package name is `ydentifi`.

---

## Contents

- [Before the first call](#before-the-first-call)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Error handling](#error-handling)
- [Limits](#limits)
- [Deadlines](#deadlines)
- [Streaming](#streaming)
- [Concurrency](#concurrency)
- [Security](#security)
- [API reference](#api-reference)
  - [Users](#users)
    - [CreateUser](#createuser) · [BulkCreateUsers](#bulkcreateusers) · [GetUser](#getuser) · [ExportUsers](#exportusers) · [UpdateUserStatus](#updateuserstatus) · [DeleteUser](#deleteuser) · [UnlockUserRequestLimits](#unlockuserrequestlimits)
  - [Devices](#devices)
    - [ListDevicesForUser](#listdevicesforuser) · [RevokeDevice](#revokedevice) · [BanDevice](#bandevice) · [UnbanDevice](#unbandevice)
  - [Challenges](#challenges)
    - [IssueAuthChallenge](#issueauthchallenge) · [AwaitChallenge](#awaitchallenge) · [ListActiveChallenges](#listactivechallenges) · [SubmitOfflineAnswer](#submitofflineanswer)
  - [TOTP](#totp)
    - [IssueUserTOTPEnrollment](#issueusertotpenrollment) · [VerifyUserTOTP](#verifyusertotp)
  - [Enrollment and recovery](#enrollment-and-recovery)
    - [IssueEnrollmentInvite](#issueenrollmentinvite) · [IssueRecoveryInvite](#issuerecoveryinvite)
- [Types](#types)
- [Version](#version)
- [Examples](#examples)

---

## Before the first call

The client calls a deployment of the Ydentifi server, which is self-hosted. The deployment's operator provides three inputs, and a fourth where it applies:

- **The server's address**: the host and port of its relying-party listener. The server listens on port 50051 unless its configuration sets another; a deployment behind a load balancer may publish another port, such as 443. An address without a port means port 443.
- **The relying party's certificate and private key**, issued by the deployment's certificate authority.
- **The deployment's CA bundle**, with which the client verifies the server.
- **The server's name**, optional: the name the server's certificate is verified against, given with `WithServerName` or `YDFI_SERVER_NAME` when the certificate does not name the host of the address, as when the address is an IP address.

A wrong CA bundle, server name or client certificate fails the TLS handshake, and the call returns an error that matches `ErrUnavailable`. When the address resolves to more than one IP address, the error describes the last address tried, and can read as a network fault, such as `network is unreachable` for an IPv6 address the host cannot reach. The text of every `ErrUnavailable` error that carries no reason therefore ends with a note that the TLS handshake may have failed, whatever the cause: a host name that does not resolve and a refused connection carry the same note. With `GRPC_GO_LOG_SEVERITY_LEVEL=warning` set, gRPC's log names the handshake's failure, such as `x509: certificate signed by unknown authority`.

The Ydentifi documentation describes how a deployment is run, in the [Quickstart](https://ydentifi.io/docs/quickstart); how relying-party certificates are issued, under [Certificates & PKI](https://ydentifi.io/docs/certificates); and how relying parties and users are managed, under [Manage RPs & users](https://ydentifi.io/docs/manage). The [documentation](https://ydentifi.io/docs) covers the rest, including the [limits and quotas](https://ydentifi.io/docs/limits).

---

## Quick start

```go
package main

import (
	"context"
	"log"
	"time"

	ydentifi "github.com/ydentifi/go"
)

func main() {
	client, err := ydentifi.New(
		ydentifi.WithServerAddr("auth.example.com:443"),
		ydentifi.WithCertFiles("/etc/ydentifi/rp.crt", "/etc/ydentifi/rp.key"),
		ydentifi.WithCAFile("/etc/ydentifi/ca.pem"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	opaqueID, err := client.CreateUser(ctx)
	if err != nil {
		log.Fatal(err)
	}
	log.Println("created user:", opaqueID)
}
```

One `Client` is built with `New`, shared by all goroutines, and closed with `Close` when it is no longer needed. `New` does not connect; the first call does.

When the server's certificate does not name the host of the address, as when the address is an IP address, `ydentifi.WithServerName` gives the name the certificate is verified against, as described under [The address](#the-address).

---

## Configuration

`New` applies its options in order; a later option replaces what an earlier one set. Whatever the options leave unset is read from the environment.

**Required**

| Variable | Option | Purpose |
|---|---|---|
| `YDFI_SERVER_ADDR` | `WithServerAddr(host:port)` | The identity server's address. An empty option is refused, not filled from the variable |
| `YDFI_TLS_CERT_PATH` | `WithCertFiles` or `WithCert` | The relying party's client certificate (PEM) |
| `YDFI_TLS_KEY_PATH` | `WithCertFiles` or `WithCert` | Its private key (PEM) |
| `YDFI_TLS_CA_PATH` | `WithCAFile` or `WithCA` | The deployment's CA bundle that verifies the server (PEM) |

The two certificate variables are used only together: without a certificate option, one of them set alone is refused, with an error that names the other. `WithCertFiles` with an empty key file is refused in the same way.

**Optional**

| Variable | Option | Purpose |
|---|---|---|
| `YDFI_SERVER_NAME` | `WithServerName` | The name the server's certificate is verified against: a DNS name, an IPv4 address or an IPv6 address, with no port (described below). Required when the address is an IP address |
| — | `WithUserAgent(ua)` | Replaces the default user agent, `ydentifi-go/<version>`. A user agent that holds a character outside U+0020 to U+007E is refused |
| — | `WithKeepalive(params)` | gRPC keepalive pings from the client. The server accepts a ping at most every 5 minutes, and none while no call is open; it closes a connection that pings more often. `Time` of 5 minutes or more, with `PermitWithoutStream` false, keeps the connection open |
| — | `WithLogger(logger)` | Where the client reports certificate files it does not use (described below). The default, and the logger `nil` selects, is `slog.Default()` |
| — | `WithDialOptions(...)` | Further `grpc.DialOption`s. The client's TLS credentials, authority, user agent and keepalive parameters are applied after them and take precedence. A service config from name resolution (a DNS TXT record) is ignored; one is given with `grpc.WithDefaultServiceConfig` |

The two combinations `New` refuses are a certificate given both by `WithCertFiles` and by `WithCert`, and a CA bundle given both by `WithCAFile` and by `WithCA`.

### The address

The address is a host with an optional port, checked by these rules:

1. An empty address is refused, as is one that holds any of `/ ? # @` or white space. A URL scheme such as `grpc://` is therefore refused.
2. The address has one of three shapes: `[v6]:port`, where `v6` is an IPv6 address (a zone is allowed); `host:port`, with exactly one colon; or a host with no colon. Anything else is refused: more than one colon outside brackets, a stray `[` or `]`, brackets that do not hold an IPv6 address, or an empty host.
3. A port is ASCII decimal digits with a value from 1 to 65535; leading zeros are allowed, and an empty port is refused.
4. A host that is an IP address requires `WithServerName` or `YDFI_SERVER_NAME`, which is then the verification name. For any other host, the verification name is the server name when one is given, or else the host in lower case.
5. A server name, from `WithServerName` or `YDFI_SERVER_NAME`, is checked as given, and is then used unchanged. It is one of: a DNS name of ASCII letters, digits and hyphens, in labels of 1 to 63 octets that neither begin nor end with a hyphen, with at most one trailing dot, at most 253 octets long, and with a last label that is neither all digits nor `0x` followed by hexadecimal digits only; an IPv4 address in dotted-decimal form, without leading zeros; or an IPv6 address without a zone, optionally in brackets. Any other server name is refused, including one with a port, such as `auth.example.com:443`, and the names `127.1`, `1.2.3.04` and `0x7f.1`. A host lower-cased into the verification name is not checked by this rule.

Host shapes such as `127.1`, `0x7f.1` or `2130706433` are names under these rules, not IP addresses: the server's certificate does not carry them, so TLS verification refuses them at the first call, with `ErrUnavailable`. The address is resolved through DNS, unless a proxy is in use, as described under [Proxies](#proxies); `unix:443` names the host `unix`, never a local socket.

The verification name, without a port, is the HTTP/2 `:authority` of every call, with an IPv6 address in brackets. A DNS name is also sent as the TLS server name, without a trailing dot; an IP address is not sent.

`New` returns an error that matches `ErrConfiguration` when:

- the address, the certificate and key, or the CA bundle are missing;
- the address, or the server name, breaks the rules above;
- the user agent holds a character outside U+0020 to U+007E;
- the certificate, or the CA bundle, is given both as files and as PEM;
- a file cannot be read (the error names it by its base name only, never its directory);
- the certificate, key or CA bundle does not parse, including any one certificate of a chain or bundle, or the key is not the certificate's;
- a CA bundle is given but holds no certificate;
- gRPC cannot build a connection from the dial options.

### Proxies

The gRPC library, grpc-go, reads an HTTP proxy from the environment, and the client keeps that behavior. `HTTPS_PROXY`, or else `https_proxy`, names the proxy, as a URL or as `host:port`; `HTTP_PROXY` is not read. The proxy is spoken to in plain HTTP, whatever the scheme of its URL, and a user name and password in the URL are sent to it in the clear, as `Proxy-Authorization: Basic`. `NO_PROXY`, or else `no_proxy`, lists, separated by commas, the hosts reached without the proxy: a domain name, which also covers its subdomains; a domain name with a leading dot, which covers its subdomains only; an IP address; or a range written in CIDR notation. An entry of `*` turns the proxy off. `localhost` and loopback addresses are never reached through a proxy. Go reads these variables once in a process, at the first lookup of a proxy, by gRPC or by `net/http`; a later change has no effect.

With a proxy in use, the client resolves the proxy's address, not the server's, and asks the proxy with HTTP `CONNECT` for a tunnel to the server's host and port, which the proxy resolves. The TLS handshake then runs through the tunnel with the server itself, and verifies it as it does without a proxy. A proxy that cannot be reached, or that refuses the tunnel, ends the call with `ErrUnavailable`.

`WithDialOptions(grpc.WithNoProxy())` turns the proxy off for one client, as does a dialer given with `grpc.WithContextDialer`.

### The three certificate inputs

Mutual TLS authenticates both ends of the connection. Three inputs are involved:

- **The client certificate** (`YDFI_TLS_CERT_PATH`, `WithCertFiles`, `WithCert`) identifies the relying party to the server. It names the relying party's ID, and the deployment's certificate authority issued it. The server accepts any certificate that authority issued for that ID until it expires, so a renewed certificate works beside the old one, and a leaked key works until its certificate expires.
- **The private key** (`YDFI_TLS_KEY_PATH`, `WithCertFiles`, `WithCert`) proves possession of that certificate. Its file is to be readable by the relying party's process only.
- **The CA bundle** (`YDFI_TLS_CA_PATH`, `WithCAFile`, `WithCA`) works the other way: it allows the client to check that it reached the real server. It is required, and the deployment's operator provides it: the server's certificate comes from the deployment's own CA, and the system trust store, which would trust any server a public CA names for the host, is never used. The server's certificate is also required to name it a Ydentifi server, with one URI of the form `spiffe://<trust domain>/server/<name>`; any other server is refused at the TLS handshake, with `ErrUnavailable`.

The connection uses TLS 1.3 only. The client keeps Go's default key exchange: the hybrid post-quantum group X25519MLKEM768 comes first, and under Go 1.26.12 and later the first handshake message also carries a P-384 share as the classical fallback, in place of the X25519 share of earlier Go releases. Against the Ydentifi server the group agreed is X25519MLKEM768 either way. `GODEBUG=tlsdemote256ecc=0` in the calling process restores X25519 as the fallback.

### Renewing the certificate

A certificate given by files (`WithCertFiles`, or `YDFI_TLS_CERT_PATH` and `YDFI_TLS_KEY_PATH`) is read by `New`, and read again at each new connection, during its TLS handshake. A pair that parses and is within its validity period is presented; a renewed certificate written to the same files is therefore used from the next connection onwards.

The server closes every connection at its maximum connection age: 30 minutes by default, and 24 hours at most. A renewed certificate is therefore in use within that age, and a certificate is to be renewed at least that long before it expires. Calls in flight are not affected by a renewal.

Each file is to be replaced atomically: a new file is written and then renamed over the old one. A pair that cannot be read, does not parse, or is outside its validity period is not presented; the certificate in use is presented again, and the refusal is logged at `Warn`, once while the same problem lasts, with the files named by their base names only.

A certificate given with `WithCert` is used for the client's lifetime; a new client is built to renew it. `WithCert` does not copy its arguments, which are not to be modified after the call.

### Strings

A string argument that is not valid UTF-8 is refused before any request is sent, with an error that matches `ErrInvalidArgument` and is not a `*StatusError`: no protobuf string field can carry it. Byte arguments such as `Context` are sent as they are, and the server judges them.

---

## Error handling

Every error a call returns can be examined in two ways.

**By kind**, with `errors.Is` and a sentinel:

```go
_, err := client.GetUser(ctx, opaqueID)
if errors.Is(err, ydentifi.ErrNotFound) {
	// no such user
}
```

A kind covers every reason of its code: on `IssueAuthChallenge`, `ErrNotFound` also stands for a user with no enrolled phone (`ErrorReasonNoActiveDeviceForUser`). The reason, read in detail below, tells them apart.

**By detail**, with `errors.As` and `*StatusError`:

```go
var se *ydentifi.StatusError
if errors.As(err, &se) {
	log.Printf("code=%v reason=%v trace=%s subject=%s", se.Code, se.Reason, se.TraceID, se.Subject)
	if se.Reason == ydentifi.ErrorReasonUserLocked {
		// the user is locked
	}
}
```

Both apply to the same error.

### Error kinds

| Sentinel | gRPC code | Meaning |
|---|---|---|
| `ErrNotFound` | `NotFound` | The user, device or challenge does not exist for the calling relying party. Another relying party's receives the same answer |
| `ErrAlreadyExists` | `AlreadyExists` | What the call would create already exists, as on a repeated request with the same `ChallengeID` |
| `ErrUnauthenticated` | `Unauthenticated` | The certificate passed the TLS handshake, but the server refused it: it names no relying party the server knows, or it expired after the connection opened |
| `ErrPermissionDenied` | `PermissionDenied` | The deployment's operator has disabled the relying party |
| `ErrResourceExhausted` | `ResourceExhausted` | A per-user limit is spent (reason `RATE_LIMIT_EXCEEDED`), the relying party's user cap is reached (`MAX_USERS_REACHED`), or the relying party holds 1,000 bulk-create keys |
| `ErrChallengeTooSoon` | `ResourceExhausted` | The user's newest challenge is still open and less than 15 seconds old. It also matches `ErrResourceExhausted` |
| `ErrFailedPrecondition` | `FailedPrecondition` | The call is valid, but the user or the deployment is not in a state that allows it. `Reason` names the state |
| `ErrDeviceLimitReached` | `FailedPrecondition` | The user already has 3 active devices. It also matches `ErrFailedPrecondition` |
| `ErrTOTPLocked` | `FailedPrecondition` | The user's TOTP codes are locked after 100 consecutive wrong codes. It also matches `ErrFailedPrecondition` |
| `ErrInvalidArgument` | `InvalidArgument` | A request field failed the server's checks; `Field` names it. A string argument that is not valid UTF-8, or a `TTL` the request's 32-bit field cannot carry, is refused locally with an error that matches it and carries no code (described under [Strings](#strings)); so is an offline answer of the wrong form, which also matches `ErrMalformedOfflineAnswer` |
| `ErrUnavailable` | `Unavailable` | The server could not be reached, the TLS handshake failed, or the deployment holds more users than its license allows |
| `ErrAborted` | `Aborted` | A concurrent call on the same user, device or key held a lock too long. Nothing changed; the call may be repeated |
| `ErrDeadlineExceeded` | `DeadlineExceeded` | The call ran past its deadline. It also matches `context.DeadlineExceeded` |
| `ErrCanceled` | `Canceled` | The call was cancelled, or ended or made after `Close`. It also matches `context.Canceled` |
| `ErrInternal` | `Internal` | The server failed |
| `ErrConfiguration` | — | `New` could not build a client, as described under [Configuration](#configuration). It is not a `*StatusError` |

The gRPC code `Unimplemented` matches `ErrUnimplemented`: a server that does not offer offline approval answers `SubmitOfflineAnswer` so, as described under [SubmitOfflineAnswer](#submitofflineanswer). Any other gRPC code is still a `*StatusError` and matches no sentinel.

An answer of the server that the client cannot read, such as a time that is not RFC 3339, or an empty time in a field the server always sets, returns an error that matches `ErrMalformedResponse`. It is not a `*StatusError`. A time is read by `time.Parse` with the layout `time.RFC3339Nano`, which keeps the nanosecond. That parser also accepts four forms outside RFC 3339: a comma in place of the full stop before the fraction, an hour of one digit, an offset hour of 24, and an offset minute of 60. The client reads these forms as times rather than refusing them, so that times are read by the standard library's parser alone, with no stricter parser of the SDK's own; a server that keeps to its protocol sends none of them. A server that keeps to its protocol causes `ErrMalformedResponse` in one case only: a server that does not offer offline approval answers a request of `AnswerModeOffline` with an online challenge, and `IssueAuthChallenge` refuses that answer, as described under [The offline ceremony](#the-offline-ceremony). A time the server may leave empty, such as `LastAuthenticatedAt` or `DeliveredAt`, is the zero time when it is empty.

An offline answer of the wrong form returns an error that matches `ErrMalformedOfflineAnswer`, and so `ErrInvalidArgument`, before anything is sent, as described under [SubmitOfflineAnswer](#submitofflineanswer). It is not a `*StatusError`, and a `*StatusError` never matches `ErrMalformedOfflineAnswer`: the answer is entered again, whereas the server's `ErrInvalidArgument` refuses the request itself.

### StatusError

- `Code` is the gRPC status code.
- `Reason` is the server's reason, an `ErrorReason`, to be compared with the `ErrorReason…` constants, such as `ErrorReasonUserNotFound`. It is `ErrorReasonUnspecified` when the status carries no detail: a transport error, or a status gRPC raised itself.
- `Message` is the status message.
- `TraceID` is the call's W3C trace ID, 32 hexadecimal characters, when the server attached one. With it, the deployment's operators can find the call in the server's logs.
- `Field` is the request field that failed a check, named as the server's API names it, such as `totp_code` or `location_constraint.radius_m`.
- `Subject` is what the refusal refers to, as the call named it: the opaque ID on a refusal about the user, such as `USER_NOT_FOUND` or `NO_OFFLINE_DEVICE_FOR_USER`; the device ID on `DEVICE_NOT_FOUND`; the challenge ID on `CHALLENGE_NOT_FOUND`, `ANSWER_MODE_MISMATCH` and `CHALLENGE_ALREADY_TERMINAL`. On `RATE_LIMIT_EXCEEDED` from a per-user limit, and on `CHALLENGE_TOO_SOON`, it is `<relying party ID>:<opaque ID>`; on the limit of `UnlockUserRequestLimits`, it is `unlock_guard:<relying party ID>:<opaque ID>`. The `USER_LOCKED` of `SubmitOfflineAnswer` names the opaque ID of the challenge's user, which the call does not send.
- `AutoExpiresAt` is set on `RATE_LIMIT_EXCEEDED` from a per-user limit and on `CHALLENGE_TOO_SOON`: the time from which the call is admitted again. A repetition before then is refused. It is the zero time when the server sent none.

A `*StatusError` also reads as a gRPC status: `status.Code(err)` and `status.FromError(err)` see its code, its message and every detail the server attached.

### Errors any call can return

The tables under each call list only that call's own errors. Any call can also return these:

| Sentinel | Reason | When |
|---|---|---|
| `ErrUnavailable` | — | The server cannot be reached, or the TLS handshake refused the certificate: a CA the deployment does not use issued it, or it has expired. The handshake fails before any gRPC status exists, so there is no reason |
| `ErrUnavailable` | `LICENSE_USER_CAP_REACHED` | The deployment holds over 110% of its licensed seats. Every call is refused until its operator acts |
| `ErrUnavailable` | `SERVER_UNAVAILABLE` | The server cannot read its own seat counts, so it refuses rather than guess |
| `ErrUnavailable` | `SERVER_TIMEOUT` | The server's database did not answer in time, as when it is overloaded. Retry with backoff |
| `ErrUnauthenticated` | `MTLS_CERT_REFUSED` | The certificate passed the handshake but names no relying party the server knows |
| `ErrUnauthenticated` | `MTLS_CERT_EXPIRED` | The certificate expired after the connection opened, as described under [Renewing the certificate](#renewing-the-certificate) |
| `ErrPermissionDenied` | `PERMISSION_DENIED` | The deployment's operator has disabled the relying party |
| `ErrFailedPrecondition` | `LICENSE_EXPIRED` | The deployment's license expired more than 30 days ago |
| `ErrFailedPrecondition` | `LICENSE_VIOLATED` | The server has no license loaded, or refuses the deployment's license for a reason other than its expiry and its licensed seats, such as a policy version this server does not support. Every call is refused until its operator installs a license the server accepts |
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | An ID is malformed: an opaque ID that is not 64 lowercase hexadecimal characters, a device ID that is not a UUID (an empty one included), a permanent ID that is over 256 bytes or not printable ASCII, or a challenge ID that is not a ULID. `Field` names it. The `DeviceID` of `SubmitOfflineAnswer` is the exception: it is evaluated as part of the answer, as described there |
| `ErrAborted` | `SERVER_UNAVAILABLE` | A concurrent call on the same user, device or key held a lock for over 5 seconds. Nothing changed; the call may be repeated |
| `ErrDeadlineExceeded` | — | The call ran past the deadline of its `ctx`, and the client ended it |
| `ErrDeadlineExceeded` | `SERVER_TIMEOUT` | The call ran past 30 seconds, the server's limit for a call that is not a stream, or the server ended it at the deadline of its `ctx` before the client did |
| `ErrCanceled` | — | `ctx` was cancelled, or the client was closed |
| `ErrInternal` | `SERVER_INTERNAL` | The server failed. The message carries the trace ID: `YDFI_ERROR_SERVER_INTERNAL [<trace ID>]` |
| `ErrInternal` | `SERVER_INTERNAL` | The server could not read the relying party's record to authenticate the call |

The SDK never repeats a call itself.

---

## Limits

Each user has limits of their own on the calls that reach their phone or test their codes. A call that finds a limit spent returns `ErrResourceExhausted` with reason `RATE_LIMIT_EXCEEDED`, and `AutoExpiresAt` is the time from which it is admitted again.

Each limit holds a number of attempts and earns them back one at a time. The deployment's operator chooses the relying party's plan: Standard unless another is set.

| Call | Standard | Conservative | Permissive |
|---|---|---|---|
| `IssueAuthChallenge` | 10, one back every 4 h | 3, one back every 24 h | 20, one back every hour |
| `VerifyUserTOTP` (wrong codes, and the refusals `USER_LOCKED` and `TOTP_SECRET_KEY_UNAVAILABLE`) | 5, one back every 15 min | 5, one back every 30 min | 10, one back every 5 min |
| `IssueEnrollmentInvite` | 5, one back every hour | 3, one back every 4 h | 10, one back every 30 min |
| `IssueRecoveryInvite` | 2, one back every 6 h | 2, one back every 24 h | 5, one back every 2 h |
| `IssueUserTOTPEnrollment` | 10, one back every hour | the same | the same |
| `UnlockUserRequestLimits` | 3, one back every 10 min | the same | the same |

- A limit that runs out refuses for at least 30 minutes, or until it has earned an attempt back if that takes longer.
- An approved challenge restores the user's challenge attempts in full, whether approved on the phone's connection or by an offline answer. A denial, a dismissal, a wrong offline answer or an expiry does not.
- `IssueAuthChallenge` returns `ErrChallengeTooSoon` while the user's newest challenge is still open and less than 15 seconds old. That costs no attempt. An answer or an expiry admits the next challenge at once.
- A request that fails validation (`ErrInvalidArgument`) costs no attempt on any call, except a `ChallengeID` already used for a different request, which costs one.
- `UnlockUserRequestLimits` restores all of a user's attempts. It has a limit of its own, per user.
- There is no limit on the relying party as a whole.

Other bounds:

| What | Bound |
|---|---|
| Active devices per user | 3 |
| Users per relying party | Set by the deployment's operator (`MAX_USERS_REACHED`) |
| Challenge lifetime (`TTL`) | 30 to 300 seconds, sent in whole seconds; 0, or under a second, means 60, or 120 for `AnswerModeOffline` |
| Invite lifetime (`TTL`) | 60 to 600 seconds, sent in whole seconds; 0, or under a second, means 300 |
| Challenge context | 16 to 256 bytes, as described under [IssueAuthChallenge](#issueauthchallenge); at most 160 bytes for `AnswerModeOffline` |
| Invite context | Up to 256 bytes |
| Geofence radius | 50 to 500,000 meters |
| Match code | 0 (off) or 10 to 99 |
| `BulkCreateUsers` count | 1 to 1,000,000 |
| `BulkCreateUsers` idempotency key | 1 to 255 bytes of UTF-8, no NUL; at most 1,000 keys per relying party, each held for 30 days |
| `BanDevice` reason | Up to 512 bytes of UTF-8, no NUL |
| Duration of a call that is not a stream | 30 seconds |
| Size of a request | 64 KiB. A larger request is refused with `ErrResourceExhausted` and no reason, before authentication |

---

## Deadlines

Every call honors its `ctx`: a deadline or a cancellation bounds the call. A call past its deadline returns `ErrDeadlineExceeded`, which also matches `context.DeadlineExceeded`; a cancelled call returns `ErrCanceled`, which also matches `context.Canceled`, unless the whole answer had already arrived. The client adds no deadline of its own.

The end of a call ends the client's wait, but not always the server's work. Once the server has begun their work, `UpdateUserStatus`, `DeleteUser`, `RevokeDevice`, `BanDevice`, `UnbanDevice`, `VerifyUserTOTP`, `IssueEnrollmentInvite` and `IssueRecoveryInvite` keep running on the server after the call's deadline or cancellation, for at most 10 seconds. `SubmitOfflineAnswer` does the same from the moment the server writes the answer. Their `ErrDeadlineExceeded` or `ErrCanceled` therefore does not mean that nothing changed: the outcome is unknown, and the state is read before the call is repeated.

The server ends a call that is not a stream after 30 seconds. It holds an `AwaitChallenge` stream open until the challenge is answered, or until 5 seconds after the challenge expires, when it sends `Expired`. That bound holds only while the connection works: a connection the network drops without a word is not noticed without keepalive, and a stream with no deadline then waits for ever. Every stream is therefore given a deadline on its `ctx`; for a wait, the challenge's lifetime plus a margin, such as 70 seconds for a lifetime of 60.

```go
ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
defer cancel()
for frame, err := range client.AwaitChallenge(ctx, challenge.ChallengeID) {
	if err != nil {
		return err
	}
	log.Println(frame.Status)
}
```

---

## Streaming

Three calls read a server stream and return an iterator, an `iter.Seq2`:

- `ExportUsers` yields each [`User`](#user);
- `BulkCreateUsers` yields the opaque ID of each user;
- `AwaitChallenge` yields each frame of a challenge's wait, a [`ChallengeResult`](#challengeresult).

```go
for user, err := range client.ExportUsers(ctx, "") {
	if err != nil {
		log.Fatal(err)
	}
	log.Println(user.OpaqueID)
}
```

- Each range over an iterator issues a new call. Ranging over the same iterator twice issues two calls.
- An error is yielded once, and the iteration ends after it.
- The iteration ends without an error when the server ends the stream.
- Leaving the loop early ends the call, as does the end of `ctx`. What the client had already received before the end of `ctx` is still yielded.

---

## Concurrency

A `Client` is safe for concurrent use. One client is built per identity server and shared; one gRPC connection carries every call. One range over an iterator runs in one goroutine; separate ranges are independent calls.

`Close` closes the connection. Calls in flight, unary calls and streams alike, end at once with `ErrCanceled`, unless their whole answer has already arrived; calls made after `Close` also end with `ErrCanceled`. `Close` may be called more than once and from several goroutines: the connection is closed once, and every call returns the result of that close.

---

## Security

Scanned on 17 December 2026, against the advisory databases of that day.

| Scan | Tool | Result |
|---|---|---|
| Vulnerabilities in the code the SDK calls | [govulncheck](https://go.dev/doc/security/vuln/) v1.8.0 · [Go vulnerability database](https://vuln.go.dev) | 🟢 No vulnerabilities found |
| Vulnerabilities in the dependencies | [govulncheck](https://go.dev/doc/security/vuln/) v1.8.0 · [Go vulnerability database](https://vuln.go.dev) | 🟢 No vulnerabilities found in 6 modules |
| Licences of the dependencies | [SBOM](https://github.com/ydentifi/go/blob/v0.2.1/security/sbom.cdx.json) | 🟢 6 modules: BSD-3-Clause (4), Apache-2.0 (2) |
| Secrets in the published files | [betterleaks](https://github.com/betterleaks/betterleaks) v1.9.0 | 🟢 No leaks found |
| Static analysis | [gosec](https://github.com/securego/gosec) v2.29.0 · [errcheck](https://github.com/kisielk/errcheck) v1.9.0 | 🟢 No issues found |

🟢 Nothing found · 🟡 Found, and does not affect this release: the [VEX](https://github.com/ydentifi/go/blob/v0.2.1/security/vex.openvex.json) states why · 🔴 Found, and affects this release

Vulnerabilities are to be reported to [security@ydentifi.io](mailto:security@ydentifi.io); for reference, see our [security policy](https://ydentifi.io/legal/security). [SECURITY.md](https://github.com/ydentifi/go/blob/v0.2.1/SECURITY.md) holds the SBOM, the VEX and how to verify this release.

---

## API reference

Every method takes a `context.Context` first and honors its deadline and cancellation.

IDs:

- An **opaque ID** names a user: 64 lowercase hexadecimal characters. It is the only handle the server keeps for a user, so the relying party stores it with its own user record. It is opaque.
- A **device ID** names one enrollment of one phone: a UUID.
- A **permanent ID** names one user's phone: 32 lowercase hexadecimal characters. It stands in for the ID the authenticator app on the phone reports, which the server never gives out. It is the same for the user's phone under one relying party and one deployment, and differs for another user, another relying party and another deployment; the app installed again may report a new ID, which gives the phone a new permanent ID.
- A **challenge ID** names a challenge: a 26-character ULID.

### Users

#### CreateUser

Creates an anonymous user for the calling relying party.

```go signature
func (c *Client) CreateUser(ctx context.Context) (string, error)
```

**Returns** the new user's opaque ID.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrResourceExhausted` | `MAX_USERS_REACHED` | The relying party has as many users as the operator allows. Deleting a user frees a place at once |

**Behavior**

- Every call creates a new user.
- Each server runs at most 4 user creations at once for one relying party: `CreateUser` calls and the 500-user chunks of `BulkCreateUsers` share them. The others wait, and a call that waits past its deadline returns `ErrDeadlineExceeded`. Many users are created with `BulkCreateUsers`.

---

#### BulkCreateUsers

Creates many users in one streamed call, for moving an existing user base onto Ydentifi.

```go signature
func (c *Client) BulkCreateUsers(ctx context.Context, count uint32, idempotencyKey string) iter.Seq2[string, error]
```

**Parameters**

- `count` — how many users to create: 1 to 1,000,000.
- `idempotencyKey` — a name for this batch, 1 to 255 bytes. A repeated call with the same key never creates a user twice. The same key always carries the same `count`.

**Returns** an iterator over the opaque IDs, as described under [Streaming](#streaming).

**Errors**, yielded by the iterator:

| Sentinel | Reason | When |
|---|---|---|
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | `count` is out of range, the key is empty, too long or holds NUL, or the key was used before with another `count`. `Field` is `count` when `count` is out of range, and `idempotency_key` otherwise |
| `ErrResourceExhausted` | `RATE_LIMIT_EXCEEDED` | A new key while the relying party already holds 1,000 keys. Each key is held for 30 days from its first user. A key already held is never refused. `Field` is `idempotency_key`, and the refusal carries no `AutoExpiresAt` |
| `ErrAborted` | `SERVER_UNAVAILABLE` | Another call under the same key holds it. The call may be repeated with the same key |

**Behavior**

- Users are created in chunks of 500.
- A repeated call with the same key first yields the IDs the key already created that still exist, including any that an interrupted call created but never delivered. It then creates what is missing. An ID can therefore be yielded by more than one call, and IDs are kept as a set.
- Reaching the relying party's user cap is not an error: the iteration ends normally after fewer IDs than `count`. Once the operator raises the cap, a repeated call with the same key creates the rest.

---

#### GetUser

Returns one user.

```go signature
func (c *Client) GetUser(ctx context.Context, opaqueID string) (*User, error)
```

**Returns** the [`User`](#user).

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. Another relying party's user receives the same answer. `Subject` is the opaque ID sent |

---

#### ExportUsers

Streams every user of the relying party, 500 to a page, for exports and for reconciliation with the relying party's own records.

```go signature
func (c *Client) ExportUsers(ctx context.Context, startAfterID string) iter.Seq2[*User, error]
```

**Parameters**

- `startAfterID` — where the export resumes: `""` starts from the beginning, and an opaque ID the export yielded continues after it.

**Returns** an iterator over the [`User`](#user)s, as described under [Streaming](#streaming).

**Errors**, yielded by the iterator:

| Sentinel | Reason | When |
|---|---|---|
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | `startAfterID` names no user of the relying party, including one deleted since the export yielded it. `Field` is `start_after_user_id`. The export is resumed from the ID before it, or started again from `""` |

**Behavior**

- The order of the users is unspecified.
- The server checks the certificate again before every page, so `ErrUnauthenticated` or `ErrPermissionDenied` can arrive in the middle of the stream.

---

#### UpdateUserStatus

Locks or unlocks a user.

```go signature
func (c *Client) UpdateUserStatus(ctx context.Context, opaqueID string, status UserStatus) error
```

**Parameters**

- `status` — `UserStatusLocked` or `UserStatusActive`. A locked user is refused challenges, TOTP checks and invites (`USER_LOCKED`).

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | `status` is neither `UserStatusActive` nor `UserStatusLocked` |
| `ErrAborted` | `SERVER_UNAVAILABLE` | A status change or TOTP enrollment for the same user is in flight. The call may be repeated |

**Behavior**

- Setting the status the user already has succeeds and changes nothing.
- Locking a user ends every open challenge of the user as `Expired` and revokes the user's live invites.

---

#### DeleteUser

Deletes a user, with the user's devices and challenges.

```go signature
func (c *Client) DeleteUser(ctx context.Context, opaqueID string) error
```

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |

**Behavior**

- The user's bans remain, and stay the user's: another user may enroll the phone. `UnbanDevice` with the deleted user's opaque ID and `PermanentID` lifts one later.
- An open `AwaitChallenge` on one of the user's challenges ends with `Expired` at the challenge's expiry, up to 5 seconds after it: the deletion itself does not end the wait.
- An opaque ID is never reused.

---

#### UnlockUserRequestLimits

Restores all of a user's attempts on every [per-user limit](#limits).

```go signature
func (c *Client) UnlockUserRequestLimits(ctx context.Context, opaqueID string) error
```

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |
| `ErrResourceExhausted` | `RATE_LIMIT_EXCEEDED` | This user's unlocks are spent: 3, then one back every 10 minutes, on every plan |

**Behavior**

- It is intended for the end of a completed recovery. A lost phone may have spent the user's challenge attempts on sign-ins it could not answer, and enrolling the new phone does not restore them.
- Before a recovery, it would also lift the limit on unanswered challenges, which is what stops a flood of approval requests.
- It does not unlock TOTP codes locked after 100 wrong codes (`ErrTOTPLocked`). Only a new secret does.

---

### Devices

A user may have 3 active devices. No call returns a device's history; the deployment's server logs hold it.

#### ListDevicesForUser

Lists a user's devices.

```go signature
func (c *Client) ListDevicesForUser(ctx context.Context, opaqueID string) ([]*Device, error)
```

**Returns** the user's [`Device`](#device)s, in every status: active, inactive and banned. It is empty for a user with no device.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |

**Behavior**

- Each device carries the permanent ID of its phone for the user. It differs for every user, relying party and deployment, so relying parties that compare their lists cannot link one handset's users by it, and one phone enrolled for 2 users has 2 permanent IDs.

---

#### RevokeDevice

Revokes one device. It can no longer sign in or approve, and the user's open challenges end if the device was active.

```go signature
func (c *Client) RevokeDevice(ctx context.Context, opaqueID, deviceID string) error
```

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `DEVICE_NOT_FOUND` | The user has no device with that ID under the relying party. An unknown opaque ID, another user's device and another relying party's all receive the same answer. `Subject` is the device ID sent |

**Behavior**

- The device moves to `DeviceStatusInactive`. It is used again only after the user enrolls it again.
- Revoking a device that is not active succeeds and changes nothing.
- The user's TOTP secret is not replaced: the device's copy keeps producing valid codes. `IssueUserTOTPEnrollment` with `reuseExisting` false, called **after** the revocation, takes it away. A new secret goes to every device the user still has.

---

#### BanDevice

Bans a phone for one user of the relying party: the user cannot enroll it again.

```go signature
func (c *Client) BanDevice(ctx context.Context, opaqueID, deviceID, reason string) (int32, error)
```

**Parameters**

- `deviceID` — one of the user's devices. The ban falls on its phone, for this user.
- `reason` — the relying party's note on the ban, up to 512 bytes, such as `"reported stolen"`.

**Returns** how many of the user's active devices on that phone the ban moved to `DeviceStatusBanned`: 0 or 1, since a phone is active at most once for one user.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `DEVICE_NOT_FOUND` | As for `RevokeDevice` |
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | `reason` is over 512 bytes or holds NUL |

**Behavior**

- The ban is on the phone's permanent ID for the user, not on one enrollment.
- Banning a phone that is already banned succeeds and changes nothing.
- When the ban moves the user's active device, the user's challenges still waiting for an answer end `EXPIRED` and the call returns 1. A device that is no longer active keeps its status, its phone is banned for the user all the same, and the call returns 0. No call lists the relying party's bans.
- A ban reaches no other user: another user's device on the same phone keeps its status, and another user may enroll the phone.
- A ban applies to the calling relying party only.
- The user's TOTP secret is not replaced, as for `RevokeDevice`: it is replaced after the ban, not before.

---

#### UnbanDevice

Lifts a user's ban on a phone, named by one of the user's devices or by its permanent ID.

```go signature
func (c *Client) UnbanDevice(ctx context.Context, req UnbanDeviceRequest) error
```

**Parameters**, in `UnbanDeviceRequest`:

- `OpaqueID` — the banned user. With `PermanentID`, the server checks only its form and does not look the user up, so the opaque ID of a deleted user is accepted. A ban is lifted only under the banned user's opaque ID: under another, the call succeeds and lifts nothing.
- `DeviceID` — one of the user's devices; the user's ban on its phone is lifted.
- `PermanentID` — the phone's permanent ID, as `ListDevicesForUser` returned it for the user: up to 256 bytes of printable ASCII. After `DeleteUser`, which deletes the user's devices and keeps their bans, it is the only way to name the phone.

Exactly one of `DeviceID` and `PermanentID` is set. The request is sent as given: with both set, or neither, the server refuses it with `ErrInvalidArgument` on the field `device_id`.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `DEVICE_NOT_FOUND` | With `DeviceID`: as for `RevokeDevice` |

**Behavior**

- The user's banned devices on that phone move to `DeviceStatusInactive`, not to active: the user enrolls the phone again.
- Lifting a ban that does not exist succeeds and changes nothing.

---

### Challenges

A challenge asks the user to approve something on their phone. It is issued with `IssueAuthChallenge`, and its answer is read with `AwaitChallenge`. A challenge of the offline ceremony, in which the phone needs no network connection, is answered at the relying party's terminal and submitted with `SubmitOfflineAnswer`.

#### IssueAuthChallenge

Issues a challenge to the user: to the user's phones in the online ceremony, or as request symbols for the relying party's terminal in the offline ceremony.

```go signature
func (c *Client) IssueAuthChallenge(ctx context.Context, req IssueAuthChallengeRequest) (*Challenge, error)
```

**Parameters**, in `IssueAuthChallengeRequest`:

- `OpaqueID` — the user.
- `Context` — **required.** What the user approves, as UTF-8 text the phone shows: 16 to 256 bytes, such as `"Transfer of 1,000 EUR to ACME Corp"`, and at most 160 bytes for `AnswerModeOffline`. The user's signature covers it. [The challenge text](#the-challenge-text) lists what is refused.
- `MinStrength` — **required.** The weakest unlock the approval may use: `AuthStrengthDeviceAccess` (biometric or passcode) or `AuthStrengthBiometric` (biometric only). An approval always meets it; a decline is not held to it.
- `TTL` — how long the challenge stays open: 30 to 300 seconds, sent in whole seconds, its fraction dropped. 0, or a `TTL` under a second, means 60, or 120 for `AnswerModeOffline`. A `TTL` below zero, or of 2^32 seconds or more, which the request's 32-bit field cannot carry, is refused before any request is sent, with an error that matches `ErrInvalidArgument` and is not a `*StatusError`.
- `MatchCode` — optional number matching. The relying party shows this number, 10 to 99, on its own screen; the user types it on the phone before approving. 0 turns it off.
- `LocationConstraint` — an optional geofence, described under [LocationConstraint](#locationconstraint).
- `ChallengeID` — optional: a 26-character uppercase ULID that the relying party creates, so that a request whose response was lost can be repeated without creating a second challenge. When it is empty, the server creates the ID.
- `AnswerMode` — how the user answers. `AnswerModeUnspecified`, the zero value, is the online ceremony. `AnswerModeOffline` is the offline ceremony, described under [The offline ceremony](#the-offline-ceremony).

**Returns** a [`Challenge`](#challenge). In the online ceremony, the user's enrolled phones receive the challenge. In the offline ceremony, `OfflineTargets` holds a request symbol for each phone of the user that can answer offline.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |
| `ErrNotFound` | `NO_ACTIVE_DEVICE_FOR_USER` | The user has no active device |
| `ErrFailedPrecondition` | `USER_LOCKED` | The user is locked |
| `ErrFailedPrecondition` | `NO_OFFLINE_DEVICE_FOR_USER` | `AnswerMode` is `AnswerModeOffline`, and none of the user's active devices can answer offline. `Subject` is the opaque ID sent. No attempt was spent; the user is asked by the online ceremony or by TOTP instead |
| `ErrFailedPrecondition` | `DEVICE_INCAPABLE` | None of the user's active devices can meet `MinStrength`, according to the capabilities each reported within the last 24 hours. A device that reported only `biometric` is also refused for `AuthStrengthDeviceAccess`; a device whose report is older than 24 hours is never refused |
| `ErrInvalidArgument` | `MIN_STRENGTH_REQUIRED` | `MinStrength` is `AuthStrengthUnspecified`. `Field` is `min_strength` |
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | A field is out of bounds or malformed: `Context` (described below), `TTL`, `MatchCode`, the geofence, an `AnswerMode` the server does not define, or a `ChallengeID` that is not an uppercase ULID. For `AnswerModeOffline`, also a geofence, a `MatchCode` other than 0, or a `Context` over 160 bytes. Or `ChallengeID` was already used for a different request. `Field` names it |
| `ErrAlreadyExists` | `CHALLENGE_ALREADY_EXISTS` | `ChallengeID` was already used for this same request: the repetition found the challenge already issued |
| `ErrChallengeTooSoon` | `CHALLENGE_TOO_SOON` | The user's newest challenge is still open and less than 15 seconds old. No attempt was spent. The call is admitted again at `AutoExpiresAt`, or once the user answers |
| `ErrResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's challenge attempts are spent, as listed under [Limits](#limits) |

Each challenge issued costs one of the user's attempts. So do these refusals: `USER_LOCKED`, `DEVICE_INCAPABLE`, and a reused `ChallengeID` (`CHALLENGE_ALREADY_EXISTS`, or `INVALID_ARGUMENT` for a different request). An unknown user, a user with no active device, a user with no device that can answer offline (`NO_OFFLINE_DEVICE_FOR_USER`), `ErrChallengeTooSoon` and a request that fails validation cost none.

**Behavior**

- A reused `ChallengeID` is compared with the challenge it names on the user, `Context`, `MinStrength`, `MatchCode`, the geofence and `AnswerMode`, not on `TTL`.
- A phone enrolled after the challenge was issued cannot answer it.
- An approval with an unlock weaker than `MinStrength` is refused to the phone and does not end the challenge, which stays open until another answer or its expiry.
- An approval that fails both the match code and the geofence ends `Rejected` with `VerificationFailureWrongMatchCode`.

**Accessibility.** `AuthStrengthBiometric` accepts a biometric only, with no passcode. Some people cannot use one, for medical or physical reasons, or for a while after an injury. For those users a flag on the relying party's own user record selects `AuthStrengthDeviceAccess`, which accepts the passcode. Ydentifi never sees the flag. The passcode is accepted in the online ceremony only: a challenge of the offline ceremony is always answered after a biometric check, whatever `MinStrength` asks.

##### The offline ceremony

In the offline ceremony the phone needs no network connection. The relying party's terminal shows a request symbol, the user's phone scans it, and the answer returns to the terminal as a code of 8 digits that the user types, or as an answer symbol that the terminal's reader reads. The relying party submits it with [`SubmitOfflineAnswer`](#submitofflineanswer).

- The terminal needs a display that can show one QR code, and a keypad, a QR reader, or both.
- The targets are the user's active devices that hold an offline key, at most 3, in enrollment order. A phone holds one where its application made one at enrollment.
- With two or more targets, the terminal lets the user choose the phone, labelled by `Name` and `Model`, and, where two look alike, by the first four characters of `DeviceID`, which the phone also shows. With one target, its symbol is shown at once. `Name` and `Model` are not checked by the server: the terminal shows them as untrusted text, escaped for the page or screen that shows them.
- `QREncoded` is drawn unchanged, as one QR code in alphanumeric mode. The terminal keeps the `DeviceID` of the symbol it shows: that device is named when the answer is submitted.
- `Context` is at most 160 bytes, besides the rules of [The challenge text](#the-challenge-text), and is refused where the phone would not show it as its bytes: the flags of England, Scotland and Wales, whose tag characters the phone's display drops, and U+180E in a Mongolian word, which an online challenge may carry. A geofence, and a `MatchCode` other than 0, are refused.
- The phone answers only after a biometric check, with no passcode, whatever `MinStrength` asks: `AuthStrengthDeviceAccess` admits the passcode in the online ceremony only.
- A `TTL` of 0 means 120 seconds.
- The challenge is not sent to the phone over its connection. `AwaitChallenge` reports its outcome as for any challenge, and `ListActiveChallenges` lists it while it is open.
- A repetition under the same `ChallengeID` returns `ErrAlreadyExists` and no symbols: the symbols of a challenge are made once.

**The terminal's session.** Each challenge is bound to the terminal session that issued it. The relying party keeps the challenge ID, and the device ID of the symbol shown, with that session on its own server, and submits an answer for that session only. The challenge ID is printed in the request symbol and is not a secret: an endpoint that takes a challenge ID and an answer from a browser without that binding lets anyone end another user's challenge, or guess at its code. When the session ends or is abandoned, no further answer is taken for its challenge, which then expires.

A server that does not offer offline approval issues an online challenge for a request of `AnswerModeOffline`, and its answer names the online mode. `IssueAuthChallenge` refuses that answer with an error that matches `ErrMalformedResponse` and is not a `*StatusError`. The online challenge that server issued runs to its expiry. An answer of `AnswerModeOffline` with no target, or with a target whose `QREncoded` is not `YOC:` followed by Base45 characters, is refused in the same way: the terminal has no symbol it may draw.

##### The challenge text

`Context` is shown to the user, and the user's signature commits to its bytes. The server therefore refuses text a phone might show as something other than its bytes. It holds at most 256 bytes, every byte counted, and at least 16 bytes besides white space and characters that draw a blank, and at least one letter, digit or emoji. Judged against Unicode 17.0, it is refused if it holds:

- bytes that are not UTF-8, or text not in Unicode NFC;
- a control character, tabs and line breaks included, or U+2028 or U+2029;
- white space at either end or two in a row, or any space but U+0020, U+00A0, U+202F and U+3000;
- a private-use, noncharacter or unassigned code point, or U+FFFC;
- a bidirectional formatting character: the embeddings, overrides and isolates, and the marks U+200E, U+200F and U+061C;
- a zero-width joiner or non-joiner outside an emoji sequence Unicode recommends or the words of a script it shapes;
- a variation selector outside a sequence that selects a glyph, or any ideographic variation selector (U+E0100–U+E01EF);
- a tag character outside the flags of England, Scotland and Wales, or a regional indicator outside a recommended flag;
- any other invisible or formatting character, among them the Arabic number signs and the other prepended concatenation marks before a number (U+0600–U+0605, U+06DD, U+070F, U+0890, U+0891, U+08E2, U+110BD and U+110CD), whose sign over the number a phone's display drops;
- a character that draws a blank though it is not a space (U+2800, U+303F, U+1D159, U+13441, U+13442, U+1DA7F, U+1DA80, U+16FE4);
- a combining mark with nothing to mark, or more than six on one character;
- an overlay or enclosing mark (canonical combining class 1, such as the strokes U+0334–U+0338, and general category Me, such as U+20DD–U+20E0), which can strike out an amount the signature still commits to. U+20E3 at the end of a keycap emoji Unicode recommends is allowed.

The refusal names the character and its byte offset.

Real text uses some of what is refused. The relying party normalizes or strips it before it issues the challenge, as neither the client nor the server changes the text (`norm.NFC.String(text)`, from `golang.org/x/text/unicode/norm`, handles the normalization):

- an emoji selector after an emoji that already shows as one (a star or check mark followed by U+FE0F), and a keycap without its U+FE0F;
- soft hyphens, and the zero-width space Thai, Khmer and Shan put between words;
- the Arabic number signs and the end of ayah before a number;
- a zero-width non-joiner where it breaks no join (Persian after alef, Sorani at a word's end);
- right-to-left marks and isolates around numbers and names;
- ideographic variation selectors in Japanese names;
- the Bassa Vah tone marks, some Vedic accents and the Church Slavonic number signs;
- tabs, line breaks, and doubled, leading or trailing spaces, and other space characters;
- the blank Braille pattern between Braille words, which is replaced by a space;
- text not in NFC: decomposed letters, marks in another order (such as Arabic shadda before its vowel, or pointed Hebrew), and Devanagari, Bengali, Gurmukhi and Oriya letters in their precomposed nukta forms.

The check is partial. It lets through:

- a space or a no-break space in each gap between words (about one bit a gap);
- a joiner after a virama in scripts whose fonts draw the same either way, such as Tamil and Sinhala (about 51 bits in 256 bytes);
- standardized variation selectors on CJK ideographs (about 42 bits), and the selector that gives a Myanmar letter its dotted form (about one bit a letter);
- up to six marks on each letter;
- emoji sequences newer than a phone's fonts, which it shows as their parts;
- look-alike letters from other scripts.

The phones draw the text from left to right in the order sent, whatever its letters, so a name in Hebrew or Arabic letters, or a single right-to-left sign in a name, cannot move the amounts and account numbers around it. Whole sentences in Hebrew or Arabic are not supported: their words and numbers follow each other from left to right, the wrong order for their reader.

---

#### AwaitChallenge

Streams the frames of a challenge's wait, up to its outcome.

```go signature
func (c *Client) AwaitChallenge(ctx context.Context, challengeID string) iter.Seq2[*ChallengeResult, error]
```

**Returns** an iterator over the [`ChallengeResult`](#challengeresult) frames, as described under [Streaming](#streaming). The first frame is the challenge's current state: `Pending`, `Delivered`, or already its outcome. The server ends the stream after the first frame whose status ends the wait, as `status.IsTerminal()` reports: `Approved`, `Denied`, `Rejected`, `Expired` or `Dismissed`, which end the challenge, or `Superseded`, which ends this wait while the challenge stays open.

```go
ctx, cancel := context.WithTimeout(ctx, 70*time.Second)
defer cancel()
for frame, err := range client.AwaitChallenge(ctx, challenge.ChallengeID) {
	if err != nil {
		return err
	}
	if frame.Status.IsTerminal() {
		log.Println("outcome:", frame.Status)
	}
}
```

**Errors**, yielded by the iterator:

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `CHALLENGE_NOT_FOUND` | The relying party has no challenge with that ID. `Subject` is the ID sent |
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | `challengeID` is not a ULID. `Field` is `challenge_id` |

**Behavior**

- A `ChallengeResult` names neither its challenge nor its user, and a wait on an approved challenge answers `Approved` again. The challenge ID is therefore kept on the relying party's server, bound to the user and the session that issued the challenge; it is never taken from the browser, and one `Approved` is accepted per challenge.
- The wait may begin before or after the user answers. An answer given before the stream opened arrives as its first frame.
- After the first frame, a frame is sent when the challenge reaches a terminal status. A delivery to the phone after the stream opened may or may not be reported by a `Delivered` frame.
- When no answer comes, the server ends the stream with `Expired` up to 5 seconds after the challenge expires. A deadline on `ctx` is required, as described under [Deadlines](#deadlines).
- A second wait on the same challenge, served by the same server, ends the first with `Superseded`.
- If the user is deleted during the wait, the wait ends with `Expired` at the challenge's expiry, up to 5 seconds after it.
- A challenge ID in lower case is answered with `CHALLENGE_NOT_FOUND`, although `IssueAuthChallenge` refuses one with `INVALID_ARGUMENT`.
- `Signature` is the phone's signature over the challenge. The server checked it before it declared `Approved`. No call returns the phone's key, so it cannot be checked independently; it is kept as a record. For a challenge of the offline ceremony it is the 64-byte ECDSA P-256 signature, `r` then `s`, of an answer symbol, and it is empty for an approval by code and on `Rejected`.

---

#### ListActiveChallenges

Lists a user's open challenges: those pending or delivered, not yet ended.

```go signature
func (c *Client) ListActiveChallenges(ctx context.Context, opaqueID string) ([]*ActiveChallenge, error)
```

**Returns** the user's [`ActiveChallenge`](#activechallenge)s, possibly none.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |

**Behavior**

- A challenge past its expiry is not listed: the call ends it as `Expired`.

---

#### SubmitOfflineAnswer

Submits the answer to a challenge of the offline ceremony: the code the user typed, or the text of the answer symbol the terminal read.

```go signature
func (c *Client) SubmitOfflineAnswer(ctx context.Context, req SubmitOfflineAnswerRequest) (ChallengeStatus, error)
```

**Parameters**, in `SubmitOfflineAnswerRequest`:

- `ChallengeID` — the challenge, as `Challenge.ChallengeID` named it.
- `DeviceID` — the device whose request symbol the terminal showed, as `OfflineTarget.DeviceID` named it.
- `Code` — the code the user typed: 8 ASCII digits, leading zeros kept, without the space the phone shows between its two halves.
- `AnswerText` — the text the terminal's reader returned for the phone's answer symbol: `YOA:` followed by 120 Base45 characters. Carriage returns and line feeds at its end, which a reader appends, are removed; nothing else is changed.

Exactly one of `Code` and `AnswerText` is set.

**Returns** the challenge's status after the answer is evaluated: `ChallengeStatusApproved`, `ChallengeStatusDenied` or `ChallengeStatusRejected`. The decline reason, the verification failure and the strength are read on `AwaitChallenge`.

The form of the answer is checked before anything is sent. A code that is not 8 ASCII digits, an answer text that does not begin `YOA:`, is not 124 bytes, holds a character outside the Base45 alphabet or does not decode to 80 bytes, and a request that sets both `Code` and `AnswerText`, are refused with an error that matches `ErrMalformedOfflineAnswer`, and so `ErrInvalidArgument`, and is not a `*StatusError`. The challenge is left as it was, and the answer may be entered again. A reader that types under another keyboard layout than the one it assumes changes letters of the prefix, and its text is refused here.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | `ChallengeID` is not a ULID. `Field` is `challenge_id` |
| `ErrNotFound` | `CHALLENGE_NOT_FOUND` | The relying party has no challenge with that ID. `Subject` is the ID sent |
| `ErrFailedPrecondition` | `ANSWER_MODE_MISMATCH` | The challenge was not issued with `AnswerModeOffline`. `Subject` is the ID sent |
| `ErrFailedPrecondition` | `CHALLENGE_ALREADY_TERMINAL` | The challenge has ended, or is past its expiry, which marks it `Expired`. `Subject` is the ID sent. A submission that loses the challenge to another one at the same moment is answered so as well; the outcome is the first frame of `AwaitChallenge` |
| `ErrFailedPrecondition` | `USER_LOCKED` | The user was locked while the call was under way. `Subject` is the user's opaque ID. A lock made before the call ends the challenge `Expired` instead, and the call is refused `CHALLENGE_ALREADY_TERMINAL` |

A refusal evaluates nothing and leaves the challenge as it was.

**Behavior**

- A challenge takes one evaluated answer, and that answer ends it. `Approved` is the right code, or an answer symbol that carries a verified approval; `Denied` is an answer symbol that carries a verified decline. Anything else ends it `Rejected`, with `VerificationFailureWrongOfflineAnswer`: a wrong code, an answer symbol whose signature does not verify under the named device's key, or a `DeviceID` that is not a target of the challenge or is not active.
- No count of wrong answers is kept. A wrong answer costs the challenge, and a further attempt needs a further challenge, which costs one of the user's attempts as any challenge does. The answer to a wrong answer carries its status and nothing more.
- An approval restores the user's challenge attempts in full. A decline, a wrong answer and an expiry do not.
- `DeviceID` is read as a UUID in its 36-character form, with its four hyphens, whatever the case of its letters. Any other form, such as a UUID in braces, with a `urn:uuid:` prefix or without hyphens, and an empty `DeviceID`, ends the challenge `Rejected` as a wrong answer.
- On `AwaitChallenge`, an approval by code carries no signature; an approval or a decline by answer symbol carries the symbol's 64-byte ECDSA P-256 signature, `r` then `s`; `Rejected` carries no expression and no signature. `AuthStrength` is `AuthStrengthBiometric` on `Approved` and `Denied`. No location is reported.
- After a call that ends without an answer, as on a deadline or a transport error, the server may have recorded the answer. The challenge's state is read with `AwaitChallenge` before the answer is sent again: a challenge that has ended holds the outcome, and an answer sent to it again is refused with `CHALLENGE_ALREADY_TERMINAL`, which does not tell how it ended; a challenge still `Pending` did not receive it.
- Answers to one challenge are sent one at a time: a further answer is sent only after the call that carried the earlier one has ended and the challenge's state has been read with `AwaitChallenge`.
- A server that does not offer offline approval answers with the gRPC code `Unimplemented`: a `*StatusError` that matches `ErrUnimplemented`.

---

### TOTP

Every user has a TOTP secret from the moment the user is created, and the user's enrolled phones receive it. Codes are 6 digits, a new one every 30 seconds, SHA-1. The secret may also be given to a standard authenticator app.

#### IssueUserTOTPEnrollment

Returns the user's TOTP secret, or replaces it with a new one.

```go signature
func (c *Client) IssueUserTOTPEnrollment(ctx context.Context, opaqueID string, reuseExisting bool) (*TOTPEnrollment, error)
```

**Parameters**

- `reuseExisting` — `true` returns the current secret. `false` replaces it with a new one, which also unlocks codes locked after 100 wrong codes.

**Returns** a [`TOTPEnrollment`](#totpenrollment): the secret in base32, its `otpauth://` URL, and that URL as a 255×255 QR code PNG. The URL's label may be changed, for example to show the user's name in an authenticator app.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |
| `ErrFailedPrecondition` | `USER_LOCKED` | The user is locked |
| `ErrFailedPrecondition` | `TOTP_SECRET_KEY_UNAVAILABLE` | `reuseExisting` is `true` and the stored secret cannot be read. A call with `false` issues a new one |
| `ErrResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's enrollment attempts are spent: 10, then one back every hour. A call answered with a secret, `USER_LOCKED` or `TOTP_SECRET_KEY_UNAVAILABLE` spends one; a call refused with `INVALID_ARGUMENT`, `USER_NOT_FOUND`, `SERVER_UNAVAILABLE` or `RATE_LIMIT_EXCEEDED` spends none |
| `ErrAborted` | `SERVER_UNAVAILABLE` | A status change or TOTP enrollment for the same user is in flight. The call may be repeated |

**Behavior**

- A new secret goes to every device the user still has.
- A secret is taken away from a phone in this order: the phone is removed (`RevokeDevice`, `BanDevice` or `IssueRecoveryInvite`); this method is called with `reuseExisting` false; the user is then locked, if required. A phone removed after the new secret was issued may already hold it. Until this call, the old secret's codes still work, so the calls follow one another directly. A locked user is refused, which is why the lock comes last.

---

#### VerifyUserTOTP

Checks a TOTP code the user typed.

```go signature
func (c *Client) VerifyUserTOTP(ctx context.Context, opaqueID, code string) (bool, error)
```

**Parameters**

- `code` — exactly 6 ASCII digits.

**Returns** `true` when the code is valid. A code is checked against the current 30-second step and the steps on either side, about 90 seconds in all, and is accepted only if its step is later than the step of the last code accepted for the same secret. **A code therefore works once**: a code already accepted, or any code of an earlier or the same step, returns `false` and spends an attempt, as a wrong code does.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | `code` is not 6 ASCII digits. `Field` is `totp_code` |
| `ErrFailedPrecondition` | `USER_LOCKED` | The user is locked. The refusal spends an attempt |
| `ErrTOTPLocked` | `TOTP_LOCKED` | The user's codes are locked after 100 consecutive wrong codes |
| `ErrFailedPrecondition` | `TOTP_SECRET_KEY_UNAVAILABLE` | The stored secret cannot be read; `IssueUserTOTPEnrollment` issues a new one. The refusal spends an attempt |
| `ErrResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's attempts are spent, as listed under [Limits](#limits) |
| `ErrAborted` | `SERVER_UNAVAILABLE` | Another `VerifyUserTOTP` for the same user is in flight. The call may be repeated |

**Behavior**

- A wrong code returns `(false, nil)` and spends an attempt. A valid code spends none.
- 100 consecutive wrong codes lock the user's codes. The 100th is checked and charged like any other, and returns `ErrTOTPLocked`. Every code after it returns `ErrTOTPLocked` without being checked or charged, a valid one too. A valid code before the 100th starts the count again.
- Only codes lock. The user stays active, and challenges still work. `User.TOTPLocked` shows the lock. Only `IssueUserTOTPEnrollment` with `reuseExisting` false lifts it.

---

### Enrollment and recovery

A user has one live invite at a time. Issuing an invite, of either kind, revokes the user's previous one.

#### IssueEnrollmentInvite

Issues an invite that the user scans with the Ydentifi app to enroll a phone.

```go signature
func (c *Client) IssueEnrollmentInvite(ctx context.Context, req IssueEnrollmentInviteRequest) (*EnrollmentInvite, error)
```

**Parameters**, in `IssueEnrollmentInviteRequest`:

- `OpaqueID` — the user.
- `TTL` — how long the invite can be scanned: 60 to 600 seconds, sent in whole seconds, its fraction dropped. 0, or a `TTL` under a second, means 300. A `TTL` below zero, or of 2^32 seconds or more, which the request's 32-bit field cannot carry, is refused before any request is sent, with an error that matches `ErrInvalidArgument` and is not a `*StatusError`.
- `Context` — optional, up to 256 bytes. The phone does not show it, and the enrollment does not sign it.

**Returns** an [`EnrollmentInvite`](#enrollmentinvite--recoveryinvite). `QRPayload` is shown as a QR code.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |
| `ErrFailedPrecondition` | `USER_LOCKED` | The user is locked. The refusal spends an attempt |
| `ErrDeviceLimitReached` | `MAX_DEVICES_REACHED` | The user already has 3 active devices. No invite was issued, and an attempt was spent. The user's devices are listed, the user (once authenticated) chooses one to remove, it is revoked, and the invite is issued again |
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | `TTL` or `Context` is out of bounds |
| `ErrResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's invite attempts are spent, as listed under [Limits](#limits) |

**Behavior**

- An invite enrolls one phone, once.
- Once the phone has claimed the invite, it has 2 more minutes to finish enrolling, even past the invite's expiry.

---

#### IssueRecoveryInvite

Revokes all of a user's active devices and issues an invite to enroll a new phone, for a user who has lost their phone.

```go signature
func (c *Client) IssueRecoveryInvite(ctx context.Context, req IssueRecoveryInviteRequest) (*RecoveryInvite, error)
```

**Parameters**, in `IssueRecoveryInviteRequest`: the same as for `IssueEnrollmentInvite`.

**Returns** a [`RecoveryInvite`](#enrollmentinvite--recoveryinvite): an invite, and `RevokedDeviceCount`, how many devices it revoked.

**Errors**

| Sentinel | Reason | When |
|---|---|---|
| `ErrNotFound` | `USER_NOT_FOUND` | No user of the relying party has that opaque ID. `Subject` is the opaque ID sent |
| `ErrFailedPrecondition` | `USER_LOCKED` | The user is locked. The refusal spends an attempt |
| `ErrInvalidArgument` | `INVALID_ARGUMENT` | `TTL` or `Context` is out of bounds |
| `ErrResourceExhausted` | `RATE_LIMIT_EXCEEDED` | The user's recovery attempts are spent, as listed under [Limits](#limits) |

**Behavior**

- **It revokes every active device of the user,** in the same step as it issues the invite, and ends every open challenge of the user as `Expired`. None of the revoked devices can sign in or approve again.
- **The server takes the call as the authority.** The relying party verifies, out of band, that the person is the user before the call.
- The revoked phones keep their copy of the TOTP secret, and the new phone receives the same secret. When a lost phone may be in someone else's hands, `IssueUserTOTPEnrollment` with `reuseExisting` false follows this call.
- After the recovery completes, `UnlockUserRequestLimits` restores the challenge attempts the lost phone spent.

---

## Types

Every enum below has a `String` method that gives the value's name, such as `"APPROVED"` for `ChallengeStatusApproved`: the same name the other Ydentifi SDKs print. A value that this SDK does not name prints as `UNKNOWN_<n>`.

### User

```go declaration
type User struct {
	OpaqueID            string
	Status              UserStatus
	CreatedAt           time.Time
	LastAuthenticatedAt time.Time // a UTC day, at midnight; zero until the first
	LastActivityAt      time.Time // a UTC day, at midnight; zero until the first
	TOTPLocked          bool      // codes locked after 100 consecutive wrong codes
}
```

`LastAuthenticatedAt` and `LastActivityAt` hold the day only, not the time.

### UserStatus

```go declaration
const (
	UserStatusUnspecified UserStatus = 0
	UserStatusActive      UserStatus = 1
	UserStatusLocked      UserStatus = 2
)
```

### Device

```go declaration
type Device struct {
	DeviceID            string         // one enrollment of one phone
	PermanentID         string         // the phone, for this user; names a banned phone to UnbanDevice
	Platform            DevicePlatform
	Status              DeviceStatus
	CreatedAt           time.Time
	LastAuthenticatedAt time.Time // a UTC day, at midnight; zero until the first
	Name                string // unchecked; shown as untrusted text
	Model               string // what the phone declared it is, such as "iPhone17,4"; unchecked
}
```

### DevicePlatform

```go declaration
const (
	DevicePlatformUnspecified DevicePlatform = 0
	DevicePlatformIOS         DevicePlatform = 1
	DevicePlatformAndroid     DevicePlatform = 2
)
```

### DeviceStatus

```go declaration
const (
	DeviceStatusUnspecified DeviceStatus = 0
	DeviceStatusActive      DeviceStatus = 1
	DeviceStatusInactive    DeviceStatus = 3 // revoked or replaced
	DeviceStatusBanned      DeviceStatus = 4
)
```

### UnbanDeviceRequest

```go declaration
type UnbanDeviceRequest struct {
	OpaqueID    string
	DeviceID    string // or
	PermanentID string
}
```

### Challenge

```go declaration
type Challenge struct {
	ChallengeID    string
	ExpiresAt      time.Time
	AnswerMode     AnswerMode
	OfflineTargets []OfflineTarget // empty unless AnswerMode is AnswerModeOffline
}
```

### AnswerMode

```go declaration
const (
	AnswerModeUnspecified AnswerMode = 0 // the online ceremony
	AnswerModeOffline     AnswerMode = 1 // the offline ceremony
)
```

### OfflineTarget

```go declaration
type OfflineTarget struct {
	DeviceID  string // named in SubmitOfflineAnswerRequest when this symbol is shown
	Name      string // unchecked; shown as untrusted text
	Model     string // as the device declared it; not verified
	Platform  DevicePlatform
	QREncoded string // "YOC:" and Base45 characters, drawn unchanged as one QR code
}
```

### SubmitOfflineAnswerRequest

```go declaration
type SubmitOfflineAnswerRequest struct {
	ChallengeID string
	DeviceID    string
	Code        string // 8 ASCII digits; or
	AnswerText  string // "YOA:" and 120 Base45 characters
}
```

A request printed with `fmt` or `log`, or passed to `slog` as a value of its own, shows `Code` and `AnswerText` as their length only. The fields read as normal, and `encoding/json` is unchanged, so `slog`'s JSON handler prints them in full when the request is inside a struct, slice or map. `fmt` also prints them in full when the request is held in an unexported field of a struct that `fmt` prints, since it then calls neither `String` nor `Format`.

### ChallengeResult

```go declaration
type ChallengeResult struct {
	Status     ChallengeStatus     // what happened
	Expression ChallengeExpression // what the user answered
	Signature  []byte              // the phone's signature, as described under AwaitChallenge

	DeclineReason       DeclineReason       // set only when Status is Denied
	VerificationFailure VerificationFailure // set only when Status is Rejected

	LocationResult *LocationResult // set only when the phone reported a location; nil otherwise
	EmittedAt      time.Time

	AuthStrength AuthStrength // the unlock the phone used; meets MinStrength only on Approved
}
```

### ChallengeStatus

```go declaration
const (
	ChallengeStatusUnspecified ChallengeStatus = 0
	ChallengeStatusPending     ChallengeStatus = 1
	ChallengeStatusDelivered   ChallengeStatus = 2
	ChallengeStatusApproved    ChallengeStatus = 3 // ends the challenge
	ChallengeStatusDenied      ChallengeStatus = 4 // ends it: the user refused
	ChallengeStatusExpired     ChallengeStatus = 5 // ends it
	ChallengeStatusSuperseded  ChallengeStatus = 6 // ends this wait; the challenge stays open
	ChallengeStatusDismissed   ChallengeStatus = 7 // ends it
	ChallengeStatusRejected    ChallengeStatus = 8 // ends it: a check refused the approval, or the offline answer was wrong
)
```

`status.IsTerminal()` reports whether a status ends a wait: each status that ends the challenge, and `Superseded`.

### ChallengeExpression / DeclineReason / VerificationFailure

```go declaration
const (
	ChallengeExpressionUnspecified ChallengeExpression = 0
	ChallengeExpressionApproved    ChallengeExpression = 1
	ChallengeExpressionDeclined    ChallengeExpression = 2
	ChallengeExpressionDismissed   ChallengeExpression = 3
)

const (
	DeclineReasonUnspecified     DeclineReason = 0
	DeclineReasonNotMe           DeclineReason = 1
	DeclineReasonSecurityConcern DeclineReason = 2
	DeclineReasonWrongDetails    DeclineReason = 3
	DeclineReasonCancelled       DeclineReason = 4
)

const (
	VerificationFailureUnspecified        VerificationFailure = 0
	VerificationFailureLocationMismatch   VerificationFailure = 1
	VerificationFailureWrongMatchCode     VerificationFailure = 2
	VerificationFailureWrongOfflineAnswer VerificationFailure = 3
)
```

### Distinguishing a refusal from a failed check

`Status` is what happened. `Expression` is what the user answered. They usually agree, and differ in one case: the user approves and a check refuses the approval. That arrives as `Rejected`, with expression `Approved`. A wrong answer to a challenge of the offline ceremony arrives as `Rejected` with `VerificationFailureWrongOfflineAnswer` and no expression, since the server cannot tell what the user answered.

```go
switch result.Status {
case ydentifi.ChallengeStatusApproved:
	// access is granted
case ydentifi.ChallengeStatusDenied:
	log.Println(result.DeclineReason) // the reason the user gave
case ydentifi.ChallengeStatusRejected:
	log.Println(result.VerificationFailure) // the check that refused
}
```

Only `Approved` grants access, so a branch on `Status` alone is safe. The other fields give an accurate record.

`Rejected` with `VerificationFailureWrongMatchCode` calls for action. A user who approves and types a number that was not on the relying party's screen is what an approval driven from another session looks like, which is what number matching exists to detect. Recording it as a decline by the user records the opposite of what happened.

### AuthStrength

```go declaration
const (
	AuthStrengthUnspecified  AuthStrength = 0 // refused as a MinStrength
	AuthStrengthDeviceAccess AuthStrength = 1 // biometric or passcode
	AuthStrengthBiometric    AuthStrength = 2 // biometric only
)
```

### ActiveChallenge

```go declaration
type ActiveChallenge struct {
	ChallengeID        string
	Status             ChallengeStatus // Pending or Delivered
	Context            []byte
	LocationConstraint *LocationConstraint
	IssuedAt           time.Time
	ExpiresAt          time.Time
	DeliveredAt        time.Time // zero until delivered
}
```

### LocationConstraint

```go declaration
type LocationConstraint struct {
	Latitude     float64 // -90 to 90
	Longitude    float64 // -180 to 180
	RadiusMeters uint32  // 50 to 500,000
	Enforcement  LocationEnforcement
}

const (
	LocationEnforcementUnspecified LocationEnforcement = 0 // refused
	LocationEnforcementAdvisory    LocationEnforcement = 1 // reported, not enforced
	LocationEnforcementRequired    LocationEnforcement = 2 // outside it, an approval is Rejected
)
```

`Enforcement` is always set: the server refuses `LocationEnforcementUnspecified`.

### LocationResult

```go declaration
type LocationResult struct {
	Bucket   LocationBucket
	Accuracy LocationAccuracy
}

const (
	LocationBucketUnspecified  LocationBucket = 0
	LocationBucketWithinRadius LocationBucket = 1
	LocationBucketNear         LocationBucket = 2
	LocationBucketFar          LocationBucket = 3
	LocationBucketUnavailable  LocationBucket = 4
	LocationBucketDeniedByUser LocationBucket = 5
)

const (
	LocationAccuracyUnspecified LocationAccuracy = 0
	LocationAccuracyHigh        LocationAccuracy = 1
	LocationAccuracyMedium      LocationAccuracy = 2
	LocationAccuracyLow         LocationAccuracy = 3
)
```

The phone checks the constraint itself and reports only a bucket and an accuracy class, with an approval. The result carries no coordinates, and it is nil on a decline, a dismissal, an expiry, and an approval without a reported location.

### EnrollmentInvite / RecoveryInvite

```go declaration
type EnrollmentInvite struct {
	InviteToken []byte
	QRPayload   []byte // shown as a QR code
	ExpiresAt   time.Time
}

type RecoveryInvite struct {
	InviteToken        []byte
	QRPayload          []byte
	ExpiresAt          time.Time
	RevokedDeviceCount uint32
}
```

`InviteToken` and `QRPayload` are secrets: whoever holds them can enroll a phone for the user. An invite printed with `fmt` or `log`, or passed to `slog` as a value of its own, shows them as their length only. The fields read as normal, and `encoding/json` is unchanged, so `slog`'s JSON handler prints them in full when the invite is inside a struct, slice or map. `fmt` also prints them in full when the invite is held in an unexported field of a struct that `fmt` prints: it then calls neither `String` nor `Format`, and prints the bytes as a list of numbers under `%v` and as text under `%s`.

### TOTPEnrollment

```go declaration
type TOTPEnrollment struct {
	QRCodePNGBase64 string // the otpauth:// URL as a QR code, a base64 PNG
	TOTPURL         string // otpauth://totp/...
	SecretBase32    string // for users who type it in
}
```

All three fields carry the TOTP secret and are not to be logged or stored in plain text. An enrollment printed with `fmt` or `log`, or passed to `slog` as a value of its own, shows them as their length only. The fields read as normal, and `encoding/json` is unchanged, so `slog`'s JSON handler prints them in full when the enrollment is inside a struct, slice or map. `fmt` also prints them in full when the enrollment is held in an unexported field of a struct that `fmt` prints, since it then calls neither `String` nor `Format`.

### StatusError

```go declaration
type StatusError struct {
	Code          codes.Code
	Reason        ErrorReason
	Message       string
	TraceID       string
	Field         string
	Subject       string
	AutoExpiresAt time.Time
}

func (e *StatusError) GRPCStatus() *status.Status
```

The fields are described under [StatusError](#statuserror) in Error handling. `ErrorReason` has a constant for every reason of the protocol, such as `ErrorReasonUserNotFound`; its `String` method gives the reason's name, such as `"USER_NOT_FOUND"`.

---

## Version

```go
ydentifi.Version // "0.2.1"
```

Versions are 0.x: a minor version may change the API.

---

## Examples

[example_test.go](https://github.com/ydentifi/go/blob/main/example_test.go) holds an example for every method.
