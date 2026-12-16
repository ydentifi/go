package ydentifi

import (
	"fmt"
	"time"

	identitypb "github.com/ydentifi/go/internal/ydfi-proto-go/identity"
)

// times parses the RFC 3339 times of one answer of the server and keeps
// the first that cannot be read.
type times struct{ err error }

// parse returns the time s holds, in a field the server always sets. An
// empty string, or a string that does not parse, is recorded as an error
// wrapping ErrMalformedResponse, and the zero time is returned.
func (ts *times) parse(field, s string) time.Time {
	if s == "" {
		if ts.err == nil {
			ts.err = fmt.Errorf("%w: %s: empty", ErrMalformedResponse, field)
		}
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil && ts.err == nil {
		ts.err = fmt.Errorf("%w: %s: %w", ErrMalformedResponse, field, err)
	}
	return t
}

// parseOptional returns the time s holds, in a field the server may leave
// empty: an empty string is the zero time. A string that does not parse is
// recorded as parse records it.
func (ts *times) parseOptional(field, s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	return ts.parse(field, s)
}

func convertUser(u *identitypb.GetUserResponse) (*User, error) {
	var ts times
	out := &User{
		OpaqueID:            u.OpaqueId,
		Status:              UserStatus(u.Status),
		CreatedAt:           ts.parse("created_at", u.CreatedAt),
		LastAuthenticatedAt: ts.parseOptional("last_authenticated_at", u.LastAuthenticatedAt),
		LastActivityAt:      ts.parseOptional("last_activity_at", u.LastActivityAt),
		TOTPLocked:          u.TotpLocked,
	}
	if ts.err != nil {
		return nil, ts.err
	}
	return out, nil
}

func convertDevice(d *identitypb.DeviceSummary) (*Device, error) {
	var ts times
	out := &Device{
		DeviceID:            d.DeviceId,
		PermanentID:         d.PermanentId,
		Platform:            DevicePlatform(d.Platform),
		Status:              DeviceStatus(d.Status),
		CreatedAt:           ts.parse("created_at", d.CreatedAt),
		LastAuthenticatedAt: ts.parseOptional("last_authenticated_at", d.LastAuthenticatedAt),
		Name:                d.Name,
		Model:               d.DeviceModel,
	}
	if ts.err != nil {
		return nil, ts.err
	}
	return out, nil
}

func convertChallengeFrame(f *identitypb.AwaitChallengeFrame) (*ChallengeResult, error) {
	var ts times
	r := &ChallengeResult{
		Status:              ChallengeStatus(f.Status),
		Expression:          ChallengeExpression(f.Expression),
		Signature:           f.Signature,
		DeclineReason:       DeclineReason(f.DeclineReason),
		VerificationFailure: VerificationFailure(f.VerificationFailure),
		EmittedAt:           ts.parse("emitted_at", f.EmittedAt),
		AuthStrength:        AuthStrength(f.AuthStrength),
	}
	if lr := f.LocationResult; lr != nil {
		r.LocationResult = &LocationResult{
			Bucket:   LocationBucket(lr.Bucket),
			Accuracy: LocationAccuracy(lr.Accuracy),
		}
	}
	if ts.err != nil {
		return nil, ts.err
	}
	return r, nil
}

func convertActiveChallenge(s *identitypb.ActiveChallengeSummary) (*ActiveChallenge, error) {
	var ts times
	a := &ActiveChallenge{
		ChallengeID: s.ChallengeId,
		Status:      ChallengeStatus(s.Status),
		Context:     s.Context,
		IssuedAt:    ts.parse("issued_at", s.IssuedAt),
		ExpiresAt:   ts.parse("expires_at", s.ExpiresAt),
		DeliveredAt: ts.parseOptional("delivered_at", s.DeliveredAt),
	}
	if lc := s.LocationConstraint; lc != nil {
		a.LocationConstraint = &LocationConstraint{
			Latitude:     lc.Latitude,
			Longitude:    lc.Longitude,
			RadiusMeters: lc.RadiusM,
			Enforcement:  LocationEnforcement(lc.Enforcement),
		}
	}
	if ts.err != nil {
		return nil, ts.err
	}
	return a, nil
}

// convertChallenge converts the answer to a request of the answer mode
// asked. An answer of another mode, one of AnswerModeOffline with no target,
// and a target whose symbol is not the text of a request symbol are refused
// with an error wrapping ErrMalformedResponse.
func convertChallenge(r *identitypb.IssueAuthChallengeResponse, asked AnswerMode) (*Challenge, error) {
	if got := AnswerMode(r.AnswerMode); got != asked {
		return nil, fmt.Errorf("%w: answer_mode: the server issued a challenge of answer mode %v for a request of answer mode %v",
			ErrMalformedResponse, got, asked)
	}
	var ts times
	out := &Challenge{
		ChallengeID: r.ChallengeId,
		ExpiresAt:   ts.parse("expires_at", r.ExpiresAt),
		AnswerMode:  AnswerMode(r.AnswerMode),
	}
	if ts.err != nil {
		return nil, ts.err
	}
	if out.AnswerMode == AnswerModeOffline && len(r.OfflineTargets) == 0 {
		return nil, fmt.Errorf("%w: offline_targets: the server issued a challenge of answer mode %v with no target",
			ErrMalformedResponse, AnswerModeOffline)
	}
	for i, t := range r.OfflineTargets {
		if !isRequestText(t.QrEncoded) {
			return nil, fmt.Errorf("%w: offline_targets.%d.qr_encoded: not %q followed by Base45 characters",
				ErrMalformedResponse, i, offlineRequestPrefix)
		}
		d := t.GetDevice()
		out.OfflineTargets = append(out.OfflineTargets, OfflineTarget{
			DeviceID:  d.GetDeviceId(),
			Name:      d.GetName(),
			Model:     d.GetDeviceModel(),
			Platform:  DevicePlatform(d.GetPlatform()),
			QREncoded: t.QrEncoded,
		})
	}
	return out, nil
}

func convertEnrollmentInvite(r *identitypb.IssueEnrollmentInviteResponse) (*EnrollmentInvite, error) {
	var ts times
	out := &EnrollmentInvite{
		InviteToken: r.InviteToken,
		QRPayload:   r.QrPayload,
		ExpiresAt:   ts.parse("expires_at", r.ExpiresAt),
	}
	if ts.err != nil {
		return nil, ts.err
	}
	return out, nil
}

func convertRecoveryInvite(r *identitypb.IssueRecoveryInviteResponse) (*RecoveryInvite, error) {
	var ts times
	out := &RecoveryInvite{
		InviteToken:        r.InviteToken,
		QRPayload:          r.QrPayload,
		ExpiresAt:          ts.parse("expires_at", r.ExpiresAt),
		RevokedDeviceCount: r.RevokedDeviceCount,
	}
	if ts.err != nil {
		return nil, ts.err
	}
	return out, nil
}

// convertAll converts each message of a list; the first that cannot be
// read ends it.
func convertAll[M, T any](in []M, convert func(M) (T, error)) ([]T, error) {
	out := make([]T, 0, len(in))
	for _, m := range in {
		v, err := convert(m)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
