package space.symbolon.android.ui

import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckResult.AccessibilityCheckResultType
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckResultUtils.matchesChecks
import com.google.android.apps.common.testing.accessibility.framework.AccessibilityCheckResultUtils.matchesTypes
import com.google.android.apps.common.testing.accessibility.framework.checks.TextContrastCheck
import com.google.android.apps.common.testing.accessibility.framework.integrations.espresso.AccessibilityValidator
import org.hamcrest.Matchers.allOf
import org.hamcrest.Matchers.equalTo

/**
 * The Accessibility Test Framework with warnings as failures (duplicate labels of buttons, small touch targets,
 * missing labels, …). One exception: contrast warnings, which ATF gives when it can only estimate the colours from
 * the screenshot; it takes the outline of Material 3 text fields (#79747E, a non-text element that needs 3:1) for
 * their text. A contrast error still fails.
 */
fun strictAccessibility(): AccessibilityValidator = AccessibilityValidator()
    .setRunChecksFromRootView(true)
    .setThrowExceptionFor(AccessibilityCheckResultType.WARNING)
    .setSuppressingResultMatcher(
        allOf(
            matchesChecks(equalTo(TextContrastCheck::class.java)),
            matchesTypes(equalTo(AccessibilityCheckResultType.WARNING)),
        ),
    )
