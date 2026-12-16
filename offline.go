package ydentifi

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	identitypb "github.com/ydentifi/go/internal/ydfi-proto-go/identity"
)

// The forms of an offline answer.
const (
	// offlineCodeDigits is the length of a code: ASCII digits only.
	offlineCodeDigits = 8
	// offlineAnswerPrefix begins the text of an answer symbol.
	offlineAnswerPrefix = "YOA:"
	// offlineRequestPrefix begins the text of a request symbol.
	offlineRequestPrefix = "YOC:"
	// offlineAnswerLen is the length of the text of an answer symbol: the
	// prefix and the Base45 encoding of 80 bytes.
	offlineAnswerLen = len(offlineAnswerPrefix) + 120
	// base45Alphabet is the alphabet of RFC 9285, section 4, in the order
	// of its values.
	base45Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
)

// SubmitOfflineAnswerRequest holds the parameters of SubmitOfflineAnswer.
// Exactly one of Code and AnswerText is set.
type SubmitOfflineAnswerRequest struct {
	// ChallengeID names the challenge, as Challenge.ChallengeID returned it.
	ChallengeID string
	// DeviceID names the device whose request symbol the terminal showed,
	// as OfflineTarget.DeviceID returned it.
	DeviceID string
	// Code is the code the user typed: 8 ASCII digits, leading zeros kept,
	// with no space or other separator.
	Code string
	// AnswerText is the text the terminal's reader returned for the
	// phone's answer symbol: "YOA:" followed by 120 Base45 characters.
	// Carriage returns and line feeds at its end, which a reader appends,
	// are removed before it is checked and sent; nothing else is changed.
	AnswerText string
}

// SubmitOfflineAnswer submits the answer to a challenge of
// AnswerModeOffline that the user brought back to the terminal: the code the
// user typed, or the text of the answer symbol the terminal read. It returns
// the challenge's status after the answer is evaluated: Approved, Denied or
// Rejected. The evaluated answer ends the challenge, whatever its outcome.
//
// The form of the answer is checked before anything is sent. A code that is
// not 8 ASCII digits, an answer text that does not begin "YOA:", is not 124
// bytes, holds a character outside the Base45 alphabet or does not decode to
// 80 bytes, or a request that sets both Code and AnswerText, is refused with
// an error that matches ErrMalformedOfflineAnswer, and so ErrInvalidArgument,
// and is not a *StatusError. The challenge is then left as it was, and the
// answer may be entered again.
//
// DeviceID is not checked: the server evaluates it as part of the answer, and
// a DeviceID that does not name a target of the challenge in the
// 36-character form of a UUID ends the challenge Rejected.
func (c *Client) SubmitOfflineAnswer(ctx context.Context, req SubmitOfflineAnswerRequest) (ChallengeStatus, error) {
	if err := checkUTF8("ChallengeID", req.ChallengeID); err != nil {
		return ChallengeStatusUnspecified, err
	}
	if err := checkUTF8("DeviceID", req.DeviceID); err != nil {
		return ChallengeStatusUnspecified, err
	}
	if !utf8.ValidString(req.Code) {
		return ChallengeStatusUnspecified, fmt.Errorf("ydentifi: Code is not valid UTF-8: %w", ErrMalformedOfflineAnswer)
	}
	if !utf8.ValidString(req.AnswerText) {
		return ChallengeStatusUnspecified, fmt.Errorf("ydentifi: AnswerText is not valid UTF-8: %w", ErrMalformedOfflineAnswer)
	}
	pb := &identitypb.SubmitOfflineAnswerRequest{
		ChallengeId: req.ChallengeID,
		DeviceId:    req.DeviceID,
	}
	switch {
	case req.Code != "" && req.AnswerText != "":
		return ChallengeStatusUnspecified, fmt.Errorf("ydentifi: Code and AnswerText are both set; an answer is one or the other: %w", ErrMalformedOfflineAnswer)
	case req.AnswerText != "":
		text, err := offlineAnswerText(req.AnswerText)
		if err != nil {
			return ChallengeStatusUnspecified, err
		}
		pb.Answer = &identitypb.SubmitOfflineAnswerRequest_CounterQr{CounterQr: []byte(text)}
	default:
		if err := checkOfflineCode(req.Code); err != nil {
			return ChallengeStatusUnspecified, err
		}
		pb.Answer = &identitypb.SubmitOfflineAnswerRequest_Code{Code: req.Code}
	}
	resp, err := c.svc.SubmitOfflineAnswer(ctx, pb)
	if err != nil {
		return ChallengeStatusUnspecified, mapErr(err)
	}
	return ChallengeStatus(resp.Status), nil
}

// checkOfflineCode returns an error that wraps ErrMalformedOfflineAnswer when
// code is not 8 ASCII digits.
func checkOfflineCode(code string) error {
	if len(code) != offlineCodeDigits {
		return fmt.Errorf("ydentifi: the code is %d bytes, not %d digits: %w", len(code), offlineCodeDigits, ErrMalformedOfflineAnswer)
	}
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return fmt.Errorf("ydentifi: the code holds a byte that is not an ASCII digit at offset %d: %w", i, ErrMalformedOfflineAnswer)
		}
	}
	return nil
}

// offlineAnswerText returns the text of an answer symbol as it is sent: s
// without the carriage returns and line feeds at its end. It returns an
// error that wraps ErrMalformedOfflineAnswer when that text does not begin
// with the prefix, is not 124 bytes, holds a character outside the Base45
// alphabet, or does not decode to 80 bytes.
func offlineAnswerText(s string) (string, error) {
	text := strings.TrimRight(s, "\r\n")
	if !strings.HasPrefix(text, offlineAnswerPrefix) {
		return "", fmt.Errorf("ydentifi: the answer text does not begin %q: %w", offlineAnswerPrefix, ErrMalformedOfflineAnswer)
	}
	if len(text) != offlineAnswerLen {
		return "", fmt.Errorf("ydentifi: the answer text is %d bytes, not %d: %w", len(text), offlineAnswerLen, ErrMalformedOfflineAnswer)
	}
	body := text[len(offlineAnswerPrefix):]
	for i := 0; i < len(body); i += 3 {
		value := 0
		for j, weight := range []int{1, 45, 45 * 45} {
			digit := strings.IndexByte(base45Alphabet, body[i+j])
			if digit < 0 {
				return "", fmt.Errorf("ydentifi: the answer text holds a character outside the Base45 alphabet at offset %d: %w",
					len(offlineAnswerPrefix)+i+j, ErrMalformedOfflineAnswer)
			}
			value += digit * weight
		}
		if value > 0xFFFF {
			return "", fmt.Errorf("ydentifi: the answer text is not Base45 at offset %d: %w", len(offlineAnswerPrefix)+i, ErrMalformedOfflineAnswer)
		}
	}
	return text, nil
}

// isRequestText reports whether s is the text of a request symbol: the
// prefix followed by one or more characters of the Base45 alphabet.
func isRequestText(s string) bool {
	body, ok := strings.CutPrefix(s, offlineRequestPrefix)
	if !ok || body == "" {
		return false
	}
	for i := range len(body) {
		if strings.IndexByte(base45Alphabet, body[i]) < 0 {
			return false
		}
	}
	return true
}
