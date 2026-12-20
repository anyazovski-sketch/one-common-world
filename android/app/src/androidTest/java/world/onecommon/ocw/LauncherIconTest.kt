package world.onecommon.ocw

import android.graphics.drawable.AdaptiveIconDrawable
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class LauncherIconTest {
    @Test
    fun applicationLauncherIconIsTheConfiguredAdaptiveArtwork() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val icon = context.packageManager.getApplicationIcon(context.packageName)
        assertTrue(
            "Application icon must resolve to the OCW adaptive launcher artwork",
            icon is AdaptiveIconDrawable
        )
        val adaptiveIcon = icon as AdaptiveIconDrawable
        assertNotNull("Launcher icon foreground must be present", adaptiveIcon.foreground)
        assertNotNull("Launcher icon background must be present", adaptiveIcon.background)
    }
}
