package world.onecommon.ocw

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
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
    fun launcherForegroundContainsTheApprovedOcwArtwork() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val icon = context.packageManager.getApplicationIcon(context.packageName)
        assertTrue("Application icon must be adaptive", icon is AdaptiveIconDrawable)

        val adaptive = icon as AdaptiveIconDrawable
        val foreground = adaptive.foreground
        assertNotNull("Launcher foreground must be present", foreground)

        val bitmap = Bitmap.createBitmap(192, 192, Bitmap.Config.ARGB_8888)
        foreground!!.setBounds(0, 0, 192, 192)
        foreground.draw(Canvas(bitmap))

        // This point is inside the light-green AI figure in the exact supplied OCW icon.
        val sample = bitmap.getPixel(96, 61)
        assertTrue(
            "Launcher foreground must contain the supplied OCW artwork, not the Android placeholder",
            Color.green(sample) > 210 &&
                Color.red(sample) > 150 &&
                Color.blue(sample) > 150
        )
    }

    @Test
    fun legacyLauncherIconResourceIsPresent() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val iconId = context.resources.getIdentifier("ic_launcher", "mipmap", context.packageName)
        assertTrue("A legacy mipmap launcher icon must be packaged", iconId != 0)
    }
}
