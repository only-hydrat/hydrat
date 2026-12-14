package org.hydrat.app

import org.junit.Assert.assertEquals
import org.junit.Test

class ConnectionPreferencesTest {
    @Test fun qualityPickerKeepsMobileDefaultAndAllowsEveryScore() {
        assertEquals(75, DEFAULT_VLESS_SCORE)
        assertEquals((50..100).toList(), vlessScoreChoices)
    }
}
