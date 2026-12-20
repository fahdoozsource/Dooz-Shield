package com.dooz.shield.security

import com.dooz.shield.common.PermissionAssessment
import org.junit.Assert.assertEquals
import org.junit.Test

class PermissionReviewPolicyTest {
    @Test
    fun socialCameraPermissionIsPlausibleButNotVerified() {
        val review = PermissionReviewPolicy.review(
            "android.permission.CAMERA",
            AppCategory.SOCIAL,
        )

        assertEquals("android.permission.CAMERA", review.permission)
        assertEquals(PermissionAssessment.EXPECTED, review.assessment)
    }

    @Test
    fun unknownCategoryDoesNotInventExpectedPurpose() {
        val review = PermissionReviewPolicy.review("CAMERA", AppCategory.UNDEFINED)

        assertEquals(PermissionAssessment.REVIEW, review.assessment)
    }

    @Test
    fun broadOrUnexpectedPermissionsAreMarkedForReview() {
        assertEquals(
            PermissionAssessment.EXTRA_RISK,
            PermissionReviewPolicy.review(
                "android.permission.MANAGE_EXTERNAL_STORAGE",
                AppCategory.PRODUCTIVITY,
            ).assessment,
        )
        assertEquals(
            PermissionAssessment.EXTRA_RISK,
            PermissionReviewPolicy.review(
                "android.permission.ACCESS_BACKGROUND_LOCATION",
                AppCategory.SOCIAL,
            ).assessment,
        )
    }

    @Test
    fun ordinaryPermissionsRemainVisibleWithoutBeingCalledSensitive() {
        val review = PermissionReviewPolicy.review(
            "android.permission.INTERNET",
            AppCategory.UNDEFINED,
        )

        assertEquals(PermissionAssessment.NORMAL, review.assessment)
    }
}
