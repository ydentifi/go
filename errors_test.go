package ydentifi

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	identitypb "github.com/ydentifi/go/internal/ydfi-proto-go/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestStatusErrorMessage(t *testing.T) {
	se := &StatusError{Message: "user not found", TraceID: "4bf92f3577b34da6a3ce929d0e0e4736"}
	if got, want := se.Error(), "ydentifi: user not found (trace_id=4bf92f3577b34da6a3ce929d0e0e4736)"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	se.TraceID = ""
	if got, want := se.Error(), "ydentifi: user not found"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

// An Unavailable error with no reason, a transport failure, says that a
// failed TLS handshake reads as a network fault; its Message stays the
// status message. One the server refuses with a reason gets no hint.
func TestAnUnavailableErrorWithNoReasonPointsAtTheHandshake(t *testing.T) {
	transport := "connection error: desc = \"transport: Error while dialing: dial tcp [fdc4::254]:50057: connect: network is unreachable\""
	se := statusError(codes.Unavailable, transport, nil)
	if se.Message != transport {
		t.Fatalf("Message = %q; want the status message", se.Message)
	}
	if want := "ydentifi: " + transport + unavailableHint; se.Error() != want {
		t.Fatalf("Error() = %q, want %q", se.Error(), want)
	}
	refused := statusError(codes.Unavailable, "server unavailable", []any{&identitypb.ErrorDetail{Reason: identitypb.ErrorReason_SERVER_UNAVAILABLE}})
	if got := refused.Error(); strings.Contains(got, "TLS handshake") {
		t.Fatalf("Error() = %q; a refusal with a reason gets no hint", got)
	}
}

// Every code that the server sends has its kind, the sentinel of the
// code; any other code has none. No status matches the local refusal of an
// offline answer, though the code InvalidArgument matches its parent kind.
func TestSDK070_EachCodeUnwrapsToItsKind(t *testing.T) {
	sentinels := map[codes.Code]error{
		codes.NotFound:           ErrNotFound,
		codes.AlreadyExists:      ErrAlreadyExists,
		codes.Unauthenticated:    ErrUnauthenticated,
		codes.PermissionDenied:   ErrPermissionDenied,
		codes.ResourceExhausted:  ErrResourceExhausted,
		codes.Unavailable:        ErrUnavailable,
		codes.InvalidArgument:    ErrInvalidArgument,
		codes.Internal:           ErrInternal,
		codes.FailedPrecondition: ErrFailedPrecondition,
		codes.Aborted:            ErrAborted,
		codes.DeadlineExceeded:   ErrDeadlineExceeded,
		codes.Canceled:           ErrCanceled,
		codes.Unimplemented:      ErrUnimplemented,
	}
	for code := codes.OK; code <= codes.Unauthenticated; code++ {
		se := &StatusError{Code: code}
		want := sentinels[code]
		if got := se.Unwrap(); got != want {
			t.Errorf("%v: Unwrap() = %v, want %v", code, got, want)
		}
		if want != nil && !errors.Is(se, want) {
			t.Errorf("%v: errors.Is(err, %v) = false", code, want)
		}
		if errors.Is(se, ErrMalformedOfflineAnswer) {
			t.Errorf("%v: a status matches ErrMalformedOfflineAnswer", code)
		}
	}
	if !errors.Is(ErrMalformedOfflineAnswer, ErrInvalidArgument) {
		t.Error("ErrMalformedOfflineAnswer does not match ErrInvalidArgument")
	}
}

// A reason narrows the kind only under the code it belongs with,
// and the narrowed kind also matches its parent kind; the context errors
// match their codes.
func TestSDK070_AReasonNarrowsTheKindUnderItsCodeOnly(t *testing.T) {
	cases := []struct {
		code   codes.Code
		reason ErrorReason
		target error
		want   bool
	}{
		{codes.FailedPrecondition, ErrorReasonMaxDevicesReached, ErrDeviceLimitReached, true},
		{codes.InvalidArgument, ErrorReasonMaxDevicesReached, ErrDeviceLimitReached, false},
		{codes.FailedPrecondition, ErrorReasonUserLocked, ErrDeviceLimitReached, false},
		{codes.ResourceExhausted, ErrorReasonChallengeTooSoon, ErrChallengeTooSoon, true},
		{codes.FailedPrecondition, ErrorReasonChallengeTooSoon, ErrChallengeTooSoon, false},
		{codes.ResourceExhausted, ErrorReasonRateLimitExceeded, ErrChallengeTooSoon, false},
		{codes.FailedPrecondition, ErrorReasonTOTPLocked, ErrTOTPLocked, true},
		{codes.ResourceExhausted, ErrorReasonTOTPLocked, ErrTOTPLocked, false},
		{codes.FailedPrecondition, ErrorReasonUserLocked, ErrTOTPLocked, false},
		{codes.DeadlineExceeded, ErrorReasonUnspecified, context.DeadlineExceeded, true},
		{codes.Canceled, ErrorReasonUnspecified, context.DeadlineExceeded, false},
		{codes.Canceled, ErrorReasonUnspecified, context.Canceled, true},
		{codes.DeadlineExceeded, ErrorReasonUnspecified, context.Canceled, false},
		{codes.NotFound, ErrorReasonUserNotFound, ErrInvalidArgument, false},
	}
	for _, c := range cases {
		se := &StatusError{Code: c.code, Reason: c.reason}
		if got := errors.Is(se, c.target); got != c.want {
			t.Errorf("%v %v: errors.Is(err, %v) = %v, want %v", c.code, c.reason, c.target, got, c.want)
		}
	}
	// A reason sentinel also matches the sentinel of its code.
	for _, c := range []struct {
		code   codes.Code
		reason ErrorReason
		parent error
	}{
		{codes.ResourceExhausted, ErrorReasonChallengeTooSoon, ErrResourceExhausted},
		{codes.FailedPrecondition, ErrorReasonMaxDevicesReached, ErrFailedPrecondition},
		{codes.FailedPrecondition, ErrorReasonTOTPLocked, ErrFailedPrecondition},
	} {
		if se := (&StatusError{Code: c.code, Reason: c.reason}); !errors.Is(se, c.parent) {
			t.Errorf("%v %v does not match its parent kind %v", c.code, c.reason, c.parent)
		}
	}
}

// A string that is not valid UTF-8 is refused with an error that matches
// ErrInvalidArgument and is not a *StatusError.
func TestCheckUTF8(t *testing.T) {
	if err := checkUTF8("opaqueID", "abcé"); err != nil {
		t.Fatalf("valid UTF-8: %v", err)
	}
	err := checkUTF8("opaqueID", "abc\xff")
	var se *StatusError
	if !errors.Is(err, ErrInvalidArgument) || errors.As(err, &se) {
		t.Fatalf("invalid UTF-8: %v; want ErrInvalidArgument that is not a *StatusError", err)
	}
	if got, want := err.Error(), "ydentifi: opaqueID is not valid UTF-8: ydentifi: invalid argument"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestChallengeStatusIsTerminal(t *testing.T) {
	terminal := map[ChallengeStatus]bool{
		ChallengeStatusApproved: true, ChallengeStatusDenied: true, ChallengeStatusRejected: true,
		ChallengeStatusExpired: true, ChallengeStatusSuperseded: true, ChallengeStatusDismissed: true,
	}
	for s := ChallengeStatus(0); s <= 9; s++ {
		if got := s.IsTerminal(); got != terminal[s] {
			t.Errorf("%v.IsTerminal() = %v, want %v", s, got, terminal[s])
		}
	}
}

// An answer with a reason that the SDK does not name keeps the kind of its
// code, its reason as a number and its fields; the first ErrorDetail is read
// wherever it stands among the details.
func TestSDK074_AnAnswerNewerThanTheSDK(t *testing.T) {
	trace := strings.Repeat("ab", 16)
	detail := &identitypb.ErrorDetail{Reason: 9999, TraceId: trace, Field: "opaque_id", Subject: "s"}
	for _, other := range []bool{false, true} {
		details := []any{detail}
		if other {
			details = []any{wrapperspb.String("newer"), detail}
		}
		se := statusError(codes.FailedPrecondition, "refused", details)
		if !errors.Is(se, ErrFailedPrecondition) || errors.Is(se, ErrDeviceLimitReached) || errors.Is(se, ErrTOTPLocked) {
			t.Errorf("other detail first %v: want ErrFailedPrecondition and no narrowed kind", other)
		}
		if se.Reason != 9999 || se.Reason.String() != "UNKNOWN_9999" || se.TraceID != trace || se.Field != "opaque_id" || se.Subject != "s" {
			t.Errorf("other detail first %v: reason %v (%d), trace %q, field %q, subject %q", other, se.Reason, int(se.Reason), se.TraceID, se.Field, se.Subject)
		}
	}
}

// A code the SDK does not know matches no kind, and the answer keeps its
// code, its reason and its trace ID.
func TestSDK074_ACodeTheSDKDoesNotKnow(t *testing.T) {
	trace := strings.Repeat("ab", 16)
	detail := &identitypb.ErrorDetail{Reason: 9999, TraceId: trace, Field: "opaque_id", Subject: "s"}
	answer := func(code codes.Code) *StatusError {
		t.Helper()
		st, err := status.New(code, "refused").WithDetails(detail)
		if err != nil {
			t.Fatal(err)
		}
		var se *StatusError
		if !errors.As(mapErr(st.Err()), &se) {
			t.Fatalf("%v: not a *StatusError", code)
		}
		return se
	}
	se := answer(codes.Code(42))
	if se.Unwrap() != nil || se.Code != codes.Code(42) || se.Reason != 9999 || se.TraceID != trace {
		t.Errorf("code 42: Unwrap %v, code %v, reason %d, trace %q", se.Unwrap(), se.Code, int(se.Reason), se.TraceID)
	}
}

// Each answer that carries a time, with one time field that is
// not RFC 3339, and then with each time field empty: an empty time that the
// server always sets is refused, and one that it may leave empty is the
// zero time.
func TestSDK075_AnAnswerTheSDKCannotRead(t *testing.T) {
	const good, bad = "2026-11-18T12:00:00Z", "yesterday"
	// Strings that are not RFC 3339 times: a word, and the forms a lenient
	// ISO 8601 reader takes.
	notTimes := []string{bad, "2026-11-18", "2026-11-18T12:00:00", "20261118T120000Z", "2026-11-18 12:00:00Z", "2026-11-18T12:00:00+0000"}
	pick := func(field, want, s string) string {
		if field == want {
			return s
		}
		return good
	}
	// always is whether the server always sets the field: it always sets
	// eight of them and may leave four empty.
	type answerCase struct {
		answer, field string
		always        bool
		convert       func(field, s string) (any, error)
	}
	var cases []answerCase
	for _, f := range []string{"created_at", "last_authenticated_at", "last_activity_at"} {
		cases = append(cases, answerCase{"user", f, f == "created_at", func(field, s string) (any, error) {
			return convertUser(&identitypb.GetUserResponse{
				CreatedAt:           pick(field, "created_at", s),
				LastAuthenticatedAt: pick(field, "last_authenticated_at", s),
				LastActivityAt:      pick(field, "last_activity_at", s),
			})
		}})
	}
	for _, f := range []string{"created_at", "last_authenticated_at"} {
		cases = append(cases, answerCase{"device", f, f == "created_at", func(field, s string) (any, error) {
			return convertDevice(&identitypb.DeviceSummary{
				CreatedAt:           pick(field, "created_at", s),
				LastAuthenticatedAt: pick(field, "last_authenticated_at", s),
			})
		}})
	}
	for _, f := range []string{"issued_at", "expires_at", "delivered_at"} {
		cases = append(cases, answerCase{"active challenge", f, f != "delivered_at", func(field, s string) (any, error) {
			return convertActiveChallenge(&identitypb.ActiveChallengeSummary{
				IssuedAt:    pick(field, "issued_at", s),
				ExpiresAt:   pick(field, "expires_at", s),
				DeliveredAt: pick(field, "delivered_at", s),
			})
		}})
	}
	cases = append(cases, []answerCase{
		{"challenge", "expires_at", true, func(_, s string) (any, error) {
			return convertChallenge(&identitypb.IssueAuthChallengeResponse{ExpiresAt: s}, AnswerModeUnspecified)
		}},
		{"wait-stream frame", "emitted_at", true, func(_, s string) (any, error) {
			return convertChallengeFrame(&identitypb.AwaitChallengeFrame{EmittedAt: s})
		}},
		{"enrollment invite", "expires_at", true, func(_, s string) (any, error) {
			return convertEnrollmentInvite(&identitypb.IssueEnrollmentInviteResponse{ExpiresAt: s})
		}},
		{"recovery invite", "expires_at", true, func(_, s string) (any, error) {
			return convertRecoveryInvite(&identitypb.IssueRecoveryInviteResponse{ExpiresAt: s})
		}},
	}...)

	for _, c := range cases {
		texts := notTimes
		if c.always {
			texts = append([]string{""}, notTimes...)
		}
		for _, s := range texts {
			_, err := c.convert(c.field, s)
			var se *StatusError
			switch {
			case !errors.Is(err, ErrMalformedResponse):
				t.Errorf("%s, %s %q: %v; want ErrMalformedResponse", c.answer, c.field, s, err)
			case errors.As(err, &se):
				t.Errorf("%s, %s: %v is a *StatusError", c.answer, c.field, err)
			case !strings.Contains(err.Error(), c.field):
				t.Errorf("%s: %q does not name %s", c.answer, err, c.field)
			}
		}
		if _, err := c.convert(c.field, good); err != nil {
			t.Errorf("%s, %s %q: %v", c.answer, c.field, good, err)
		}
		if _, err := c.convert(c.field, ""); !c.always && err != nil {
			t.Errorf("%s, %s empty: %v; want the zero time", c.answer, c.field, err)
		}
	}

	// Two times that cannot be read, empty or not RFC 3339: the first is named.
	_, err := convertUser(&identitypb.GetUserResponse{CreatedAt: bad, LastActivityAt: bad})
	if err == nil || !strings.Contains(err.Error(), "created_at") || strings.Contains(err.Error(), "last_activity_at") {
		t.Errorf("two bad times: %v; want created_at named alone", err)
	}
	_, err = convertActiveChallenge(&identitypb.ActiveChallengeSummary{ExpiresAt: bad})
	if err == nil || !strings.Contains(err.Error(), "issued_at") || strings.Contains(err.Error(), "expires_at") {
		t.Errorf("an empty issued_at and a bad expires_at: %v; want issued_at named alone", err)
	}
	_, err = convertActiveChallenge(&identitypb.ActiveChallengeSummary{IssuedAt: bad})
	if err == nil || !strings.Contains(err.Error(), "issued_at") || strings.Contains(err.Error(), "expires_at") {
		t.Errorf("a bad issued_at and an empty expires_at: %v; want issued_at named alone", err)
	}

	// The times the server may leave empty are the zero time.
	u, err := convertUser(&identitypb.GetUserResponse{CreatedAt: good})
	if err != nil || !u.LastAuthenticatedAt.IsZero() || !u.LastActivityAt.IsZero() {
		t.Errorf("user with empty times: %+v, %v", u, err)
	}
	d, err := convertDevice(&identitypb.DeviceSummary{CreatedAt: good})
	if err != nil || !d.LastAuthenticatedAt.IsZero() {
		t.Errorf("device with an empty time: %+v, %v", d, err)
	}
	// The server always sets emitted_at, so a frame without it is refused.
	f, err := convertChallengeFrame(&identitypb.AwaitChallengeFrame{})
	if f != nil || !errors.Is(err, ErrMalformedResponse) || !strings.Contains(err.Error(), "emitted_at") {
		t.Errorf("frame with an empty time: %+v, %v; want ErrMalformedResponse naming emitted_at", f, err)
	}
	a, err := convertActiveChallenge(&identitypb.ActiveChallengeSummary{IssuedAt: good, ExpiresAt: good})
	if err != nil || !a.DeliveredAt.IsZero() {
		t.Errorf("active challenge with an empty time: %+v, %v", a, err)
	}

	// A list ends at its first answer that cannot be read.
	devices, err := convertAll([]*identitypb.DeviceSummary{{CreatedAt: good}, {CreatedAt: bad}}, convertDevice)
	if !errors.Is(err, ErrMalformedResponse) || devices != nil {
		t.Errorf("list with a bad device: %v, %v; want ErrMalformedResponse and no list", devices, err)
	}
	devices, err = convertAll([]*identitypb.DeviceSummary{{CreatedAt: good}, {CreatedAt: good}}, convertDevice)
	if err != nil || len(devices) != 2 {
		t.Errorf("list of two devices: %v, %v", devices, err)
	}
}

// A frame's location result keeps its bucket and its accuracy.
func TestAFrameKeepsItsLocationResult(t *testing.T) {
	r, err := convertChallengeFrame(&identitypb.AwaitChallengeFrame{
		Status:         identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_APPROVED,
		EmittedAt:      "2026-11-18T12:00:00Z",
		LocationResult: &identitypb.LocationResult{Bucket: identitypb.LocationBucket_LOCATION_BUCKET_NEAR, Accuracy: identitypb.LocationAccuracy_LOCATION_ACCURACY_MEDIUM},
	})
	if err != nil || r.Status != ChallengeStatusApproved || r.LocationResult == nil ||
		*r.LocationResult != (LocationResult{Bucket: LocationBucketNear, Accuracy: LocationAccuracyMedium}) {
		t.Errorf("frame with a location result: %+v, %v", r, err)
	}
}

// itemsAnswered stands in for the server's answer to ExportUsers and
// AwaitChallenge with the pages or frames it holds, and records the context
// of the call. The server never sends an item the SDK cannot read, so the
// answer is made here.
type itemsAnswered struct {
	identitypb.IdentityServiceClient
	pages  []*identitypb.ExportUsersResponse
	frames []*identitypb.AwaitChallengeFrame
	ctx    context.Context
}

func (s *itemsAnswered) ExportUsers(ctx context.Context, _ *identitypb.ExportUsersRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[identitypb.ExportUsersResponse], error) {
	s.ctx = ctx
	return &answeredStream[identitypb.ExportUsersResponse]{items: s.pages}, nil
}

func (s *itemsAnswered) AwaitChallenge(ctx context.Context, _ *identitypb.AwaitChallengeRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[identitypb.AwaitChallengeFrame], error) {
	s.ctx = ctx
	return &answeredStream[identitypb.AwaitChallengeFrame]{items: s.frames}, nil
}

type answeredStream[T any] struct {
	grpc.ClientStream
	items []*T
}

func (s *answeredStream[T]) Recv() (*T, error) {
	if len(s.items) == 0 {
		return nil, io.EOF
	}
	item := s.items[0]
	s.items = s.items[1:]
	return item, nil
}

// An item of a stream that cannot be read ends the sequence with one
// ErrMalformedResponse, after the items before it, the earlier users of the
// same page included, and the call is cancelled (SDK-STR-007).
func TestSDKSTR007_AStreamEndsAtAnItemItCannotRead(t *testing.T) {
	const good, bad = "2026-11-18T12:00:00Z", "yesterday"
	type yielded struct {
		item string
		err  error
	}
	check := func(name string, svc *itemsAnswered, got []yielded, want []string) {
		t.Helper()
		if len(got) != len(want)+1 {
			t.Fatalf("%s: %d elements %+v; want %v and then the error", name, len(got), got, want)
		}
		for i, w := range want {
			if got[i].err != nil || got[i].item != w {
				t.Errorf("%s: element %d is %+v; want %q", name, i, got[i], w)
			}
		}
		last := got[len(want)]
		var se *StatusError
		if !errors.Is(last.err, ErrMalformedResponse) || errors.As(last.err, &se) || !strings.Contains(last.err.Error(), "created_at") && !strings.Contains(last.err.Error(), "emitted_at") {
			t.Errorf("%s: last element %v; want ErrMalformedResponse naming the time", name, last.err)
		}
		if !errors.Is(svc.ctx.Err(), context.Canceled) {
			t.Errorf("%s: the call's context is %v; want it cancelled", name, svc.ctx.Err())
		}
	}

	users := &itemsAnswered{pages: []*identitypb.ExportUsersResponse{
		{Users: []*identitypb.GetUserResponse{{OpaqueId: "u1", CreatedAt: good}}},
		{Users: []*identitypb.GetUserResponse{{OpaqueId: "u2", CreatedAt: good}, {OpaqueId: "u3", CreatedAt: bad}, {OpaqueId: "u4", CreatedAt: good}}},
		{Users: []*identitypb.GetUserResponse{{OpaqueId: "u5", CreatedAt: good}}},
	}}
	c := &Client{svc: users, closing: context.Background()}
	var got []yielded
	for u, err := range c.ExportUsers(context.Background(), "") {
		if err != nil {
			got = append(got, yielded{err: err})
			continue
		}
		got = append(got, yielded{item: u.OpaqueID})
	}
	check("ExportUsers", users, got, []string{"u1", "u2"})

	frames := &itemsAnswered{frames: []*identitypb.AwaitChallengeFrame{
		{Status: identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_PENDING, EmittedAt: good},
		{Status: identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_APPROVED, EmittedAt: bad},
		{Status: identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_EXPIRED, EmittedAt: good},
	}}
	c = &Client{svc: frames, closing: context.Background()}
	got = nil
	for r, err := range c.AwaitChallenge(context.Background(), "ch") {
		if err != nil {
			got = append(got, yielded{err: err})
			continue
		}
		got = append(got, yielded{item: r.Status.String()})
	}
	check("AwaitChallenge", frames, got, []string{ChallengeStatusPending.String()})
}
