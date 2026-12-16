package ydentifi

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	identitypb "github.com/ydentifi/go/internal/ydfi-proto-go/identity"
)

// An issuing response of another answer mode than the request's is refused
// as an answer the client does not accept, in either direction; a response
// of the mode asked is read whole.
func TestConvertChallengeRefusesAnotherAnswerMode(t *testing.T) {
	const expires = "2026-11-18T12:00:00Z"
	for _, c := range []struct {
		asked AnswerMode
		got   identitypb.AnswerMode
	}{
		{AnswerModeOffline, identitypb.AnswerMode_ANSWER_MODE_UNSPECIFIED},
		{AnswerModeUnspecified, identitypb.AnswerMode_ANSWER_MODE_OFFLINE},
		{AnswerModeOffline, identitypb.AnswerMode(2)},
	} {
		ch, err := convertChallenge(&identitypb.IssueAuthChallengeResponse{ChallengeId: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: expires, AnswerMode: c.got}, c.asked)
		var se *StatusError
		if ch != nil || !errors.Is(err, ErrMalformedResponse) || errors.As(err, &se) || !strings.Contains(err.Error(), "answer_mode") {
			t.Errorf("asked %v, answered %v: %v, %v; want ErrMalformedResponse naming answer_mode", c.asked, c.got, ch, err)
		}
	}

	ch, err := convertChallenge(&identitypb.IssueAuthChallengeResponse{ChallengeId: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: expires}, AnswerModeUnspecified)
	if err != nil || ch.AnswerMode != AnswerModeUnspecified || ch.OfflineTargets != nil || !ch.ExpiresAt.Equal(time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("online challenge: %+v, %v", ch, err)
	}

	ch, err = convertChallenge(&identitypb.IssueAuthChallengeResponse{
		ChallengeId: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
		ExpiresAt:   expires,
		AnswerMode:  identitypb.AnswerMode_ANSWER_MODE_OFFLINE,
		OfflineTargets: []*identitypb.OfflineTarget{
			{Device: &identitypb.OfflineTargetDevice{DeviceId: "d1", Name: "Work phone", DeviceModel: "iPhone17,4", Platform: identitypb.DevicePlatform_DEVICE_PLATFORM_IOS}, QrEncoded: "YOC:1"},
			{Device: &identitypb.OfflineTargetDevice{DeviceId: "d2", Platform: identitypb.DevicePlatform_DEVICE_PLATFORM_ANDROID}, QrEncoded: "YOC:2"},
			{QrEncoded: "YOC:3"},
		},
	}, AnswerModeOffline)
	want := []OfflineTarget{
		{DeviceID: "d1", Name: "Work phone", Model: "iPhone17,4", Platform: DevicePlatformIOS, QREncoded: "YOC:1"},
		{DeviceID: "d2", Platform: DevicePlatformAndroid, QREncoded: "YOC:2"},
		{QREncoded: "YOC:3"},
	}
	if err != nil || ch.AnswerMode != AnswerModeOffline || ch.ChallengeID != "01ARZ3NDEKTSV4RRFFQ69G5FAV" || len(ch.OfflineTargets) != len(want) {
		t.Fatalf("offline challenge: %+v, %v", ch, err)
	}
	for i, w := range want {
		if ch.OfflineTargets[i] != w {
			t.Errorf("target %d: %+v; want %+v", i, ch.OfflineTargets[i], w)
		}
	}

	// The answer mode is checked before the times are read.
	_, err = convertChallenge(&identitypb.IssueAuthChallengeResponse{ExpiresAt: "yesterday"}, AnswerModeOffline)
	if !errors.Is(err, ErrMalformedResponse) || !strings.Contains(err.Error(), "answer_mode") {
		t.Errorf("both wrong: %v; want answer_mode named", err)
	}
}

// An issuing response of AnswerModeOffline with no target, or with a target
// whose symbol is not "YOC:" followed by Base45 characters, is refused as an
// answer the client does not accept: the terminal has nothing it may draw.
func TestConvertChallengeRefusesAnOfflineChallengeWithoutAUsableTarget(t *testing.T) {
	offline := func(symbols ...string) *identitypb.IssueAuthChallengeResponse {
		r := &identitypb.IssueAuthChallengeResponse{ChallengeId: "01ARZ3NDEKTSV4RRFFQ69G5FAV", ExpiresAt: "2026-11-18T12:00:00Z", AnswerMode: identitypb.AnswerMode_ANSWER_MODE_OFFLINE}
		for _, s := range symbols {
			r.OfflineTargets = append(r.OfflineTargets, &identitypb.OfflineTarget{Device: &identitypb.OfflineTargetDevice{DeviceId: "d"}, QrEncoded: s})
		}
		return r
	}
	for _, c := range []struct {
		name  string
		r     *identitypb.IssueAuthChallengeResponse
		field string
	}{
		{"no target", offline(), "offline_targets"},
		{"an empty symbol", offline(""), "offline_targets.0.qr_encoded"},
		{"the prefix alone", offline("YOC:"), "offline_targets.0.qr_encoded"},
		{"a link", offline("YOC:1", "https://example.com/o#YOC:1"), "offline_targets.1.qr_encoded"},
		{"a lower-case prefix", offline("yoc:1"), "offline_targets.0.qr_encoded"},
		{"a character outside the alphabet", offline("YOC:1a"), "offline_targets.0.qr_encoded"},
		{"an answer symbol", offline("YOA:1"), "offline_targets.0.qr_encoded"},
	} {
		ch, err := convertChallenge(c.r, AnswerModeOffline)
		var se *StatusError
		if ch != nil || !errors.Is(err, ErrMalformedResponse) || errors.As(err, &se) || !strings.Contains(err.Error(), c.field+":") {
			t.Errorf("%s: %v, %v; want ErrMalformedResponse naming %s", c.name, ch, err, c.field)
		}
	}
	ch, err := convertChallenge(offline("YOC:0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"), AnswerModeOffline)
	if err != nil || len(ch.OfflineTargets) != 1 {
		t.Errorf("every character of the alphabet: %+v, %v; want the target", ch, err)
	}
}

// The request carries the answer mode the caller sets, the zero value
// included. An interceptor of the caller's reads the request on its way to
// the connection; the call's context is already cancelled, so the call then
// ends with ErrCanceled.
func TestIssueAuthChallengeSendsTheAnswerMode(t *testing.T) {
	var sent *identitypb.IssueAuthChallengeRequest
	capture := grpc.WithUnaryInterceptor(func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		sent, _ = req.(*identitypb.IssueAuthChallengeRequest)
		return invoker(ctx, method, req, reply, cc, opts...)
	})
	c := newTestClient(t, capture)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, m := range []AnswerMode{AnswerModeUnspecified, AnswerModeOffline, AnswerMode(7)} {
		sent = nil
		_, err := c.IssueAuthChallenge(ctx, IssueAuthChallengeRequest{AnswerMode: m})
		if !errors.Is(err, ErrCanceled) || sent == nil || int32(sent.GetAnswerMode()) != int32(m) {
			t.Errorf("%v: sent %v, %v; want the mode sent", m, sent.GetAnswerMode(), err)
		}
	}
}
