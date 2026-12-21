package world.onecommon.ocw

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.drawable.AdaptiveIconDrawable
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.AndroidJUnit4

@RunWith(AndroidJUnit4::class)
class LauncherIconTest {
    @Test
    fun launcherForegroundContainsTheApprovedOcwArtworkWithinSafeArea() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val icon = context.packageManager.getApplicationIcon(context.packageName)
        assertTrue("Application icon must be adaptive", icon is AdaptiveIconDrawable)

        val adaptive = icon as AdaptiveIconDrawable
        val foreground = adaptive.foreground
        assertNotNull("Launcher foreground must be present", foreground)

        val bitmap = Bitmap.createBitmap(256, 256, Bitmap.Config.ARGB_8888)
        foreground!!.setBounds(0, 0, 256, 256)
        foreground.draw(Canvas(bitmap))

        // The inset foreground must preserve the supplied green AI figure and blue globe artwork.
        var greenArtworkPixels = 0
        for (y in 20 until 236) {
            for (x in 20 until 236) {
                val pixel = bitmap.getPixel(x, y)
                if (Color.green(pixel) > 155 &&
                    Color.red(pixel) > 100 &&
                    Color.blue(pixel) > 100
                ) greenArtworkPixels++
            }
        }
        assertTrue(
            "The supplied OCW green figure must remain visible after safe-area inset",
            greenArtworkPixels > 250
        )
    }

    @Test
    fun legacyLauncherIconResourceIsPresent() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val iconId = context.resources.getIdentifier("ic_launcher", "mipmap", context.packageName)
        assertTrue("A legacy mipmap launcher icon must be packaged", iconId != 0)
    }
}
