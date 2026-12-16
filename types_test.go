package ydentifi

import (
	"testing"

	identitypb "github.com/ydentifi/go/internal/ydfi-proto-go/identity"
)

// Each exported constant of an enum holds the number of the protocol value
// it names, since a value crosses the wire as its number, and each enum has
// one constant for every value of the protocol's enum. ErrorReason is
// generated from the protocol and checked by TestErrorReasonsAreExported.
func TestEnumConstantsHoldTheProtocolNumbers(t *testing.T) {
	type constant struct {
		name          string
		sdk, protocol int32
	}
	for _, e := range []struct {
		enum      string
		values    map[int32]string
		constants []constant
	}{
		{"UserStatus", identitypb.UserStatus_name, []constant{
			{"UserStatusUnspecified", int32(UserStatusUnspecified), int32(identitypb.UserStatus_USER_STATUS_UNSPECIFIED)},
			{"UserStatusActive", int32(UserStatusActive), int32(identitypb.UserStatus_USER_STATUS_ACTIVE)},
			{"UserStatusLocked", int32(UserStatusLocked), int32(identitypb.UserStatus_USER_STATUS_LOCKED)},
		}},
		{"DevicePlatform", identitypb.DevicePlatform_name, []constant{
			{"DevicePlatformUnspecified", int32(DevicePlatformUnspecified), int32(identitypb.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED)},
			{"DevicePlatformIOS", int32(DevicePlatformIOS), int32(identitypb.DevicePlatform_DEVICE_PLATFORM_IOS)},
			{"DevicePlatformAndroid", int32(DevicePlatformAndroid), int32(identitypb.DevicePlatform_DEVICE_PLATFORM_ANDROID)},
		}},
		{"DeviceStatus", identitypb.DeviceStatus_name, []constant{
			{"DeviceStatusUnspecified", int32(DeviceStatusUnspecified), int32(identitypb.DeviceStatus_DEVICE_STATUS_UNSPECIFIED)},
			{"DeviceStatusActive", int32(DeviceStatusActive), int32(identitypb.DeviceStatus_DEVICE_STATUS_ACTIVE)},
			{"DeviceStatusInactive", int32(DeviceStatusInactive), int32(identitypb.DeviceStatus_DEVICE_STATUS_INACTIVE)},
			{"DeviceStatusBanned", int32(DeviceStatusBanned), int32(identitypb.DeviceStatus_DEVICE_STATUS_BANNED)},
		}},
		{"AnswerMode", identitypb.AnswerMode_name, []constant{
			{"AnswerModeUnspecified", int32(AnswerModeUnspecified), int32(identitypb.AnswerMode_ANSWER_MODE_UNSPECIFIED)},
			{"AnswerModeOffline", int32(AnswerModeOffline), int32(identitypb.AnswerMode_ANSWER_MODE_OFFLINE)},
		}},
		{"ChallengeStatus", identitypb.AuthChallengeStatus_name, []constant{
			{"ChallengeStatusUnspecified", int32(ChallengeStatusUnspecified), int32(identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_UNSPECIFIED)},
			{"ChallengeStatusPending", int32(ChallengeStatusPending), int32(identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_PENDING)},
			{"ChallengeStatusDelivered", int32(ChallengeStatusDelivered), int32(identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_DELIVERED)},
			{"ChallengeStatusApproved", int32(ChallengeStatusApproved), int32(identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_APPROVED)},
			{"ChallengeStatusDenied", int32(ChallengeStatusDenied), int32(identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_DENIED)},
			{"ChallengeStatusExpired", int32(ChallengeStatusExpired), int32(identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_EXPIRED)},
			{"ChallengeStatusSuperseded", int32(ChallengeStatusSuperseded), int32(identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_SUPERSEDED)},
			{"ChallengeStatusDismissed", int32(ChallengeStatusDismissed), int32(identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_DISMISSED)},
			{"ChallengeStatusRejected", int32(ChallengeStatusRejected), int32(identitypb.AuthChallengeStatus_AUTH_CHALLENGE_STATUS_REJECTED)},
		}},
		{"ChallengeExpression", identitypb.AuthChallengeExpression_name, []constant{
			{"ChallengeExpressionUnspecified", int32(ChallengeExpressionUnspecified), int32(identitypb.AuthChallengeExpression_AUTH_CHALLENGE_EXPRESSION_UNSPECIFIED)},
			{"ChallengeExpressionApproved", int32(ChallengeExpressionApproved), int32(identitypb.AuthChallengeExpression_AUTH_CHALLENGE_EXPRESSION_APPROVED)},
			{"ChallengeExpressionDeclined", int32(ChallengeExpressionDeclined), int32(identitypb.AuthChallengeExpression_AUTH_CHALLENGE_EXPRESSION_DECLINED)},
			{"ChallengeExpressionDismissed", int32(ChallengeExpressionDismissed), int32(identitypb.AuthChallengeExpression_AUTH_CHALLENGE_EXPRESSION_DISMISSED)},
		}},
		{"DeclineReason", identitypb.DeclineReason_name, []constant{
			{"DeclineReasonUnspecified", int32(DeclineReasonUnspecified), int32(identitypb.DeclineReason_DECLINE_REASON_UNSPECIFIED)},
			{"DeclineReasonNotMe", int32(DeclineReasonNotMe), int32(identitypb.DeclineReason_DECLINE_REASON_NOT_ME)},
			{"DeclineReasonSecurityConcern", int32(DeclineReasonSecurityConcern), int32(identitypb.DeclineReason_DECLINE_REASON_SECURITY_CONCERN)},
			{"DeclineReasonWrongDetails", int32(DeclineReasonWrongDetails), int32(identitypb.DeclineReason_DECLINE_REASON_WRONG_DETAILS)},
			{"DeclineReasonCancelled", int32(DeclineReasonCancelled), int32(identitypb.DeclineReason_DECLINE_REASON_CANCELLED)},
		}},
		{"VerificationFailure", identitypb.VerificationFailure_name, []constant{
			{"VerificationFailureUnspecified", int32(VerificationFailureUnspecified), int32(identitypb.VerificationFailure_VERIFICATION_FAILURE_UNSPECIFIED)},
			{"VerificationFailureLocationMismatch", int32(VerificationFailureLocationMismatch), int32(identitypb.VerificationFailure_VERIFICATION_FAILURE_LOCATION_MISMATCH)},
			{"VerificationFailureWrongMatchCode", int32(VerificationFailureWrongMatchCode), int32(identitypb.VerificationFailure_VERIFICATION_FAILURE_WRONG_MATCH_CODE)},
			{"VerificationFailureWrongOfflineAnswer", int32(VerificationFailureWrongOfflineAnswer), int32(identitypb.VerificationFailure_VERIFICATION_FAILURE_WRONG_OFFLINE_ANSWER)},
		}},
		{"AuthStrength", identitypb.AuthStrength_name, []constant{
			{"AuthStrengthUnspecified", int32(AuthStrengthUnspecified), int32(identitypb.AuthStrength_AUTH_STRENGTH_UNSPECIFIED)},
			{"AuthStrengthDeviceAccess", int32(AuthStrengthDeviceAccess), int32(identitypb.AuthStrength_AUTH_STRENGTH_DEVICE_ACCESS)},
			{"AuthStrengthBiometric", int32(AuthStrengthBiometric), int32(identitypb.AuthStrength_AUTH_STRENGTH_BIOMETRIC)},
		}},
		{"LocationBucket", identitypb.LocationBucket_name, []constant{
			{"LocationBucketUnspecified", int32(LocationBucketUnspecified), int32(identitypb.LocationBucket_LOCATION_BUCKET_UNSPECIFIED)},
			{"LocationBucketWithinRadius", int32(LocationBucketWithinRadius), int32(identitypb.LocationBucket_LOCATION_BUCKET_WITHIN_RADIUS)},
			{"LocationBucketNear", int32(LocationBucketNear), int32(identitypb.LocationBucket_LOCATION_BUCKET_NEAR)},
			{"LocationBucketFar", int32(LocationBucketFar), int32(identitypb.LocationBucket_LOCATION_BUCKET_FAR)},
			{"LocationBucketUnavailable", int32(LocationBucketUnavailable), int32(identitypb.LocationBucket_LOCATION_BUCKET_UNAVAILABLE)},
			{"LocationBucketDeniedByUser", int32(LocationBucketDeniedByUser), int32(identitypb.LocationBucket_LOCATION_BUCKET_DENIED_BY_USER)},
		}},
		{"LocationAccuracy", identitypb.LocationAccuracy_name, []constant{
			{"LocationAccuracyUnspecified", int32(LocationAccuracyUnspecified), int32(identitypb.LocationAccuracy_LOCATION_ACCURACY_UNSPECIFIED)},
			{"LocationAccuracyHigh", int32(LocationAccuracyHigh), int32(identitypb.LocationAccuracy_LOCATION_ACCURACY_HIGH)},
			{"LocationAccuracyMedium", int32(LocationAccuracyMedium), int32(identitypb.LocationAccuracy_LOCATION_ACCURACY_MEDIUM)},
			{"LocationAccuracyLow", int32(LocationAccuracyLow), int32(identitypb.LocationAccuracy_LOCATION_ACCURACY_LOW)},
		}},
		{"LocationEnforcement", identitypb.LocationEnforcement_name, []constant{
			{"LocationEnforcementUnspecified", int32(LocationEnforcementUnspecified), int32(identitypb.LocationEnforcement_LOCATION_ENFORCEMENT_UNSPECIFIED)},
			{"LocationEnforcementAdvisory", int32(LocationEnforcementAdvisory), int32(identitypb.LocationEnforcement_LOCATION_ENFORCEMENT_ADVISORY)},
			{"LocationEnforcementRequired", int32(LocationEnforcementRequired), int32(identitypb.LocationEnforcement_LOCATION_ENFORCEMENT_REQUIRED)},
		}},
	} {
		for _, c := range e.constants {
			if c.sdk != c.protocol {
				t.Errorf("%s = %d; want %d, the number of the protocol value", c.name, c.sdk, c.protocol)
			}
		}
		if len(e.constants) != len(e.values) {
			t.Errorf("%s has %d constants; the protocol's enum has %d values", e.enum, len(e.constants), len(e.values))
		}
	}
}
